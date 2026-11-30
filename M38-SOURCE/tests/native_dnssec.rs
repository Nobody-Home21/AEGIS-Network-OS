//! Offline DNSSEC interoperability proof. The ephemeral signing authority is
//! diagnostic-only; it is never installed into the appliance trust store.
//! BIND command syntax: https://bind9.readthedocs.io/en/stable/manpages.html
use aegis::policy::{self, Policy};
use anyhow::{bail, ensure, Context, Result};
use serde_json::json;
use std::{
    fs,
    net::{Ipv4Addr, UdpSocket},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const ZONE: &str = "secure.aegis.test";

struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
struct Fixture {
    work: tempfile::TempDir,
    peer_root: PathBuf,
    namespace: Option<String>,
    children: Vec<OwnedChild>,
    command_index: usize,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.children.clear();
        if let Some(name) = self.namespace.take() {
            let _ = Command::new("/usr/sbin/ip")
                .args(["netns", "delete", &name])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}
impl Fixture {
    fn new() -> Result<Self> {
        ensure!(
            std::env::var("AEGIS_NATIVE_DNSSEC_GUEST").as_deref() == Ok("1"),
            "explicit guest opt-in required"
        );
        aegis::maintenance::require_appliance()?;
        ensure!(
            fs::metadata("/proc/self/ns/net")?.ino() != fs::metadata("/proc/1/ns/net")?.ino(),
            "refusing initial network namespace"
        );
        ensure!(
            unsafe { libc::unshare(libc::CLONE_NEWNS) } == 0,
            "private mount namespace unavailable"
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
            "cannot make diagnostic mounts private"
        );
        let peer_root = PathBuf::from(
            std::env::var("AEGIS_DNSSEC_PEER_ROOT")
                .unwrap_or_else(|_| "/run/aegis-native-fixture/dnssec-engines".into()),
        );
        ensure!(
            peer_root.is_absolute() && peer_root.join("usr/sbin/named").is_file(),
            "verified diagnostic BIND closure is required"
        );
        let mut fixture = Self {
            work: tempfile::tempdir()?,
            peer_root,
            namespace: None,
            children: vec![],
            command_index: 0,
        };
        let links: serde_json::Value = serde_json::from_slice(&fixture.run(
            false,
            "/usr/sbin/ip",
            &["-j", "link", "show"],
        )?)?;
        let permitted = [
            "lo", "tunl0", "sit0", "gre0", "gretap0", "erspan0", "ip6tnl0", "ip6gre0",
        ];
        ensure!(
            links
                .as_array()
                .context("invalid link observations")?
                .iter()
                .all(|v| {
                    permitted.contains(&v["ifname"].as_str().unwrap_or(""))
                        && !v["flags"]
                            .as_array()
                            .is_some_and(|a| a.iter().any(|v| v == "UP"))
                }),
            "requires a pristine child network namespace"
        );
        Ok(fixture)
    }
    fn command(&self, peer: bool, binary: &str) -> Command {
        let mut command = Command::new(if peer {
            self.peer_root.join(binary.trim_start_matches('/'))
        } else {
            PathBuf::from(binary)
        });
        command
            .current_dir(self.work.path())
            .env_remove("LD_PRELOAD");
        if peer {
            command.env(
                "LD_LIBRARY_PATH",
                self.peer_root.join("usr/lib/x86_64-linux-gnu"),
            );
        }
        command
    }
    fn run(&mut self, peer: bool, binary: &str, args: &[&str]) -> Result<Vec<u8>> {
        self.command_index += 1;
        let path = self
            .work
            .path()
            .join(format!("command-{}.log", self.command_index));
        let stdout = fs::File::create(&path)?;
        let mut child = OwnedChild(
            self.command(peer, binary)
                .args(args)
                .stdin(Stdio::null())
                .stdout(stdout.try_clone()?)
                .stderr(stdout)
                .spawn()?,
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = child.0.try_wait()? {
                let bytes = aegis::storage::read_bounded(&path, 1024 * 1024)?;
                ensure!(
                    status.success(),
                    "diagnostic command {binary} failed: {}",
                    String::from_utf8_lossy(&bytes)
                );
                return Ok(bytes);
            }
            ensure!(
                Instant::now() < deadline,
                "deadline for diagnostic command {binary}"
            );
            thread::sleep(Duration::from_millis(50));
        }
    }
    fn spawn(&mut self, peer: bool, binary: &str, args: &[&str], label: &str) -> Result<()> {
        let file = fs::File::create(self.work.path().join(format!("{label}.log")))?;
        let child = self
            .command(peer, binary)
            .args(args)
            .stdin(Stdio::null())
            .stdout(file.try_clone()?)
            .stderr(file)
            .spawn()?;
        self.children.push(OwnedChild(child));
        Ok(())
    }
    fn ip(&mut self, args: &[&str]) -> Result<()> {
        self.run(false, "/usr/sbin/ip", args)?;
        Ok(())
    }
    fn setup_network(&mut self) -> Result<String> {
        let name = format!("aegis-dnssec-{}", std::process::id());
        ensure!(
            !Path::new("/run/netns").join(&name).exists(),
            "refusing an existing peer namespace"
        );
        self.ip(&["netns", "add", &name])?;
        self.namespace = Some(name.clone());
        self.ip(&["link", "set", "lo", "up"])?;
        self.ip(&["link", "add", "wan0", "type", "dummy"])?;
        self.ip(&["address", "add", "198.51.100.53/24", "dev", "wan0"])?;
        self.ip(&["link", "set", "wan0", "up"])?;
        self.ip(&[
            "link",
            "add",
            "lan0",
            "type",
            "veth",
            "peer",
            "name",
            "dnsclient",
        ])?;
        self.ip(&["link", "set", "dnsclient", "netns", &name])?;
        self.ip(&["address", "add", "192.168.50.1/24", "dev", "lan0"])?;
        self.ip(&["link", "set", "lan0", "up"])?;
        self.ip(&[
            "netns",
            "exec",
            &name,
            "/usr/sbin/ip",
            "link",
            "set",
            "lo",
            "up",
        ])?;
        self.ip(&[
            "netns",
            "exec",
            &name,
            "/usr/sbin/ip",
            "address",
            "add",
            "192.168.50.2/24",
            "dev",
            "dnsclient",
        ])?;
        self.ip(&[
            "netns",
            "exec",
            &name,
            "/usr/sbin/ip",
            "link",
            "set",
            "dnsclient",
            "up",
        ])?;
        Ok(name)
    }
    fn signing_zone(&mut self) -> Result<String> {
        self.run(
            true,
            "/usr/bin/dnssec-keygen",
            &["-q", "-a", "ECDSAP256SHA256", "-n", "ZONE", ZONE],
        )?;
        let ksk = self.run(
            true,
            "/usr/bin/dnssec-keygen",
            &[
                "-q",
                "-a",
                "ECDSAP256SHA256",
                "-f",
                "KSK",
                "-n",
                "ZONE",
                ZONE,
            ],
        )?;
        let key = String::from_utf8(ksk)?.trim().to_owned();
        ensure!(
            key.starts_with('K') && !key.contains('/') && !key.contains('\n'),
            "unexpected signing key identity"
        );
        // These public literals are answer data only; this offline fixture
        // never connects to them. Documentation/private addresses would be
        // stripped by the unchanged product DNS-rebinding protection.
        fs::write(self.work.path().join("zone"), format!("$ORIGIN {ZONE}.\n$TTL 60\n@ IN SOA ns.{ZONE}. hostmaster.{ZONE}. (1 60 60 3600 60)\n@ IN NS ns.{ZONE}.\nns IN A 198.51.100.53\ngood IN A 8.8.4.4\nbad IN A 9.9.9.9\nprivate IN A 192.168.50.99\n"))?;
        self.run(
            true,
            "/usr/bin/dnssec-signzone",
            &[
                "-n",
                "1",
                "-S",
                "-a",
                "-x",
                "-o",
                ZONE,
                "-f",
                "zone.signed",
                "zone",
            ],
        )?;
        let signed = fs::read_to_string(self.work.path().join("zone.signed"))?;
        ensure!(
            signed.matches("9.9.9.9").count() == 1,
            "ambiguous bogus-answer fixture"
        );
        fs::write(
            self.work.path().join("zone.signed"),
            signed.replace("9.9.9.9", "9.9.9.10"),
        )?;
        // Only the answer data changes: the original valid RRSIG remains, so
        // the authoritative server remains reachable while validation fails.
        let ds = self.run(
            true,
            "/usr/bin/dnssec-dsfromkey",
            &["-2", &format!("{key}.key")],
        )?;
        let ds = String::from_utf8(ds)?;
        let fields: Vec<_> = ds.split_whitespace().collect();
        let index = fields
            .iter()
            .position(|f| *f == "DS")
            .context("missing DS record")?;
        let values = fields
            .get(index + 1..index + 5)
            .context("incomplete DS record")?;
        ensure!(
            values[0].parse::<u16>().is_ok()
                && values[1] == "13"
                && values[2] == "2"
                && values[3].len() == 64
                && values[3].bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid fixture DS record"
        );
        Ok(format!(
            "trust-anchor={ZONE},{},{},{},{}\n",
            values[0], values[1], values[2], values[3]
        ))
    }
    fn print_logs(&self) {
        for name in ["named.log", "dnsmasq.log"] {
            if let Ok(bytes) = aegis::storage::read_bounded(&self.work.path().join(name), 64 * 1024)
            {
                eprintln!(
                    "DNSSEC_DIAGNOSTIC {name}: {}",
                    String::from_utf8_lossy(&bytes)
                );
            }
        }
    }
}

#[derive(Debug)]
struct DnsAnswer {
    rcode: u8,
    authenticated: bool,
    addresses: Vec<Ipv4Addr>,
}
fn skip_name(bytes: &[u8], cursor: &mut usize) -> Result<()> {
    for _ in 0..128 {
        let length = *bytes.get(*cursor).context("truncated DNS name")?;
        *cursor += 1;
        if length == 0 {
            return Ok(());
        }
        if length & 0xc0 == 0xc0 {
            ensure!(*cursor < bytes.len(), "truncated DNS pointer");
            *cursor += 1;
            return Ok(());
        }
        ensure!(length & 0xc0 == 0 && length <= 63, "invalid DNS label");
        *cursor += usize::from(length);
        ensure!(*cursor <= bytes.len(), "DNS label exceeds packet");
    }
    bail!("DNS name exceeds diagnostic bound")
}
fn query(server: &str, name: &str) -> Result<DnsAnswer> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.connect((server, 53))?;
    let mut packet = vec![0x42, 0x15, 0x01, 0x20, 0, 1, 0, 0, 0, 0, 0, 1];
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
    socket.send(&packet)?;
    let mut bytes = [0u8; 8192];
    let count = socket.recv(&mut bytes)?;
    let bytes = &bytes[..count];
    ensure!(
        bytes.len() >= 12
            && bytes[0..2] == [0x42, 0x15]
            && bytes[2] & 0x80 != 0
            && bytes[2] & 2 == 0,
        "invalid or truncated DNS response"
    );
    let questions = u16::from_be_bytes([bytes[4], bytes[5]]);
    let answers = u16::from_be_bytes([bytes[6], bytes[7]]);
    ensure!(questions == 1 && answers <= 32, "unexpected DNS counts");
    let mut cursor = 12;
    skip_name(bytes, &mut cursor)?;
    cursor += 4;
    let mut addresses = vec![];
    for _ in 0..answers {
        skip_name(bytes, &mut cursor)?;
        let header = bytes
            .get(cursor..cursor + 10)
            .context("truncated DNS record")?;
        let kind = u16::from_be_bytes([header[0], header[1]]);
        let class = u16::from_be_bytes([header[2], header[3]]);
        let length = usize::from(u16::from_be_bytes([header[8], header[9]]));
        cursor += 10;
        let value = bytes
            .get(cursor..cursor + length)
            .context("truncated DNS value")?;
        if kind == 1 && class == 1 && length == 4 {
            addresses.push(Ipv4Addr::new(value[0], value[1], value[2], value[3]));
        }
        cursor += length;
    }
    Ok(DnsAnswer {
        rcode: bytes[3] & 15,
        authenticated: bytes[3] & 0x20 != 0,
        addresses,
    })
}
fn client_query(namespace: &str, name: &str) -> Result<DnsAnswer> {
    let namespace = fs::File::open(Path::new("/run/netns").join(namespace))?;
    let name = name.to_owned();
    thread::spawn(move || {
        ensure!(
            unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } == 0,
            "cannot enter isolated client namespace"
        );
        query("192.168.50.1", &name)
    })
    .join()
    .map_err(|_| anyhow::anyhow!("diagnostic DNS client panicked"))?
}
fn run_gate(f: &mut Fixture) -> Result<()> {
    let client = f.setup_network()?;
    let anchor = f.signing_zone()?;
    let dir = f
        .work
        .path()
        .to_str()
        .context("temporary path encoding")?
        .to_owned();
    let named = format!("options {{ directory \"{dir}\"; listen-on {{ 198.51.100.53; }}; listen-on-v6 {{ none; }}; recursion no; dnssec-validation no; allow-query {{ any; }}; pid-file \"{dir}/named.pid\"; session-keyfile \"{dir}/session.key\"; managed-keys-directory \"{dir}\"; }}; controls {{ }}; zone \"{ZONE}\" {{ type primary; file \"zone.signed\"; allow-transfer {{ none; }}; }};\n");
    fs::write(f.work.path().join("named.conf"), named)?;
    f.spawn(
        true,
        "/usr/sbin/named",
        &[
            "-g",
            "-4",
            "-n",
            "1",
            "-u",
            "root",
            "-c",
            &format!("{dir}/named.conf"),
        ],
        "named",
    )?;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if query("198.51.100.53", &format!("bad.{ZONE}"))
            .is_ok_and(|a| a.rcode == 0 && a.addresses == [Ipv4Addr::new(9, 9, 9, 10)])
        {
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "authoritative fixture did not serve its deliberately modified answer"
        );
        thread::sleep(Duration::from_millis(200));
    }
    println!("PASS: authoritative fixture serves modified signed data without a network outage");
    let mut policy = Policy::example();
    policy.dhcp.clear();
    policy.nat.clear();
    policy.dns.client_enabled = Some(false);
    policy.dns.dnssec = true;
    policy.dns.upstream_mode = "manual".into();
    policy.dns.upstream_servers = vec!["198.51.100.53".into()];
    let mut config = policy::compile_dnsmasq(&policy).map_err(anyhow::Error::msg)?;
    ensure!(
        config.contains("dnssec\nconf-file=/etc/dnsmasq.d/trust-anchors.conf"),
        "product compiler omitted DNSSEC or its normal anchors"
    );
    config.push_str(&anchor);
    fs::write(f.work.path().join("dnsmasq.conf"), config)?;
    let nft =
        policy::compile_nft(&policy, &[], aegis::runtime::now()).map_err(anyhow::Error::msg)?;
    fs::write(f.work.path().join("firewall.nft"), nft)?;
    f.run(
        false,
        "/usr/sbin/nft",
        &["--check", "--file", &format!("{dir}/firewall.nft")],
    )?;
    f.run(
        false,
        "/usr/sbin/nft",
        &["--file", &format!("{dir}/firewall.nft")],
    )?;
    f.run(
        false,
        "/usr/sbin/dnsmasq",
        &["--test", &format!("--conf-file={dir}/dnsmasq.conf")],
    )?;
    f.spawn(
        false,
        "/usr/sbin/dnsmasq",
        &[
            "--keep-in-foreground",
            &format!("--conf-file={dir}/dnsmasq.conf"),
            &format!("--pid-file={dir}/dnsmasq.pid"),
            "--log-facility=-",
            "--log-queries=extra",
        ],
        "dnsmasq",
    )?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let good = loop {
        if let Ok(answer) = client_query(&client, &format!("good.{ZONE}")) {
            break answer;
        }
        ensure!(
            Instant::now() < deadline,
            "DNSSEC resolver readiness deadline"
        );
        thread::sleep(Duration::from_millis(200));
    };
    ensure!(
        good.rcode == 0 && good.authenticated && good.addresses == [Ipv4Addr::new(8, 8, 4, 4)],
        "valid signed answer was not authenticated: {good:?}"
    );
    println!("PASS: compiled Aegis DNSSEC accepts the valid signed answer with AD through the real firewall");
    let bad = client_query(&client, &format!("bad.{ZONE}"))?;
    ensure!(
        bad.rcode == 2 && !bad.authenticated && bad.addresses.is_empty(),
        "bogus signed data escaped validation: {bad:?}"
    );
    println!("PASS: modified signed answer is rejected with SERVFAIL and no address delivery");
    let negative = client_query(&client, &format!("absent.{ZONE}"))?;
    ensure!(
        negative.rcode == 3 && negative.authenticated && negative.addresses.is_empty(),
        "signed negative proof was not authenticated: {negative:?}"
    );
    println!("PASS: valid signed absence returns authenticated NXDOMAIN");
    let cached = client_query(&client, &format!("good.{ZONE}"))?;
    ensure!(
        cached.rcode == 0 && cached.authenticated && cached.addresses == good.addresses,
        "cached validated answer lost its identity"
    );
    println!("PASS: validated cache delivery retains AD and the exact original answer");
    let private = client_query(&client, &format!("private.{ZONE}"))?;
    ensure!(
        private.addresses.is_empty() && !private.authenticated,
        "valid DNSSEC must not bypass the private-answer rebind guard: {private:?}"
    );
    println!("PASS: a correctly signed private address remains blocked by the unchanged DNS-rebinding guard");
    println!(
        "AEGIS_DNSSEC_NATIVE_RESULT={}",
        json!({"result":"PASS","checks":6,"fixture_anchor":"ephemeral diagnostic zone only","product_anchors_unchanged":true,"rebind_guard_unchanged":true,"no_connection_to_answer_addresses":true,"zone":ZONE,"dnsmasq_sha256":aegis::storage::digest(&fs::read("/usr/sbin/dnsmasq")?)})
    );
    Ok(())
}

#[test]
#[ignore = "requires dedicated appliance and pristine child network namespace"]
fn guest_dnssec_valid_and_bogus_answers() {
    let mut fixture = Fixture::new().expect("DNSSEC diagnostic isolation");
    if let Err(error) = run_gate(&mut fixture) {
        fixture.print_logs();
        panic!("{error:#}");
    }
}
