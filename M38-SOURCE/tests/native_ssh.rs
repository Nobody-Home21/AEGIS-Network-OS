//! Disposable-appliance SSH authentication and cgroup lifecycle qualification.
//! This test does not run on a developer host or the initial network namespace.
use aegis::{
    advanced, auth::AuthService, backup, policy::Policy, runtime, ssh, ssh_scope, storage, utm,
};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    net::IpAddr,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const ADDRESS: &str = "192.168.50.1";
const ADDRESS6: &str = "2001:db8:50::1";
struct Execution {
    success: bool,
    status: String,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}
fn sftp_version_complete(bytes: &[u8]) -> Result<bool> {
    ensure!(bytes.len() <= 65536, "SFTP reply exceeds diagnostic bound");
    if bytes.len() < 4 {
        return Ok(false);
    }
    let length = u32::from_be_bytes(bytes[..4].try_into()?) as usize;
    ensure!(
        (5..=65532).contains(&length),
        "invalid bounded SFTP VERSION frame length"
    );
    if bytes.len() < length + 4 {
        return Ok(false);
    }
    ensure!(
        bytes.len() == length + 4 && bytes[4] == 2 && bytes[5..9] == [0, 0, 0, 3],
        "unexpected native SFTP VERSION response"
    );
    Ok(true)
}
#[test]
fn sftp_handshake_requires_complete_bounded_version_frame() -> Result<()> {
    let reply = [0, 0, 0, 5, 2, 0, 0, 0, 3];
    for end in 0..reply.len() {
        ensure!(!sftp_version_complete(&reply[..end])?);
    }
    ensure!(sftp_version_complete(&reply)?);
    ensure!(sftp_version_complete(&[255, 255, 255, 255]).is_err());
    ensure!(sftp_version_complete(&[0, 0, 0, 4]).is_err());
    ensure!(sftp_version_complete(&[0, 0, 0, 5, 1, 0, 0, 0, 3]).is_err());
    ensure!(sftp_version_complete(&[0, 0, 0, 5, 2, 0, 0, 0, 4]).is_err());
    let mut extra = reply.to_vec();
    extra.push(0);
    ensure!(sftp_version_complete(&extra).is_err());
    Ok(())
}
fn execution_diagnostic(label: &str, value: &Execution) {
    println!(
        "BOUNDED SSH client diagnostic: {}",
        json!({"label":label,"native_status":value.status,"success":value.success,
            "stdout_bytes":value.stdout.len(),"stdout_prefix_hex":hex::encode(&value.stdout[..value.stdout.len().min(96)]),
            "stderr_bytes":value.stderr.len(),"stderr_prefix":String::from_utf8_lossy(&value.stderr[..value.stderr.len().min(2048)])})
    );
}
fn execute(
    root: &Path,
    binary: &str,
    args: &[String],
    environment: &[(&str, &str)],
    input: Option<&[u8]>,
) -> Result<Execution> {
    execute_with_sftp_handshake(root, binary, args, environment, input, false)
}
fn execute_with_sftp_handshake(
    root: &Path,
    binary: &str,
    args: &[String],
    environment: &[(&str, &str)],
    input: Option<&[u8]>,
    hold_for_sftp_version: bool,
) -> Result<Execution> {
    ensure!(
        input.is_none_or(|bytes| bytes.len() <= 1024),
        "diagnostic input bound exceeded"
    );
    ensure!(
        !hold_for_sftp_version || input.is_some(),
        "SFTP negotiation requires an INIT message"
    );
    let name = format!("command-{:016x}", rand::random::<u64>());
    let stdout_path = root.join(format!("{name}.stdout"));
    let stderr_path = root.join(format!("{name}.stderr"));
    let stdout = storage::private_file(&stdout_path, true)?;
    let stderr = storage::private_file(&stderr_path, true)?;
    let mut command = Command::new(binary);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    for (name, value) in environment {
        command.env(name, value);
    }
    unsafe {
        command.pre_exec(|| {
            let file = libc::rlimit {
                rlim_cur: 65536,
                rlim_max: 65536,
            };
            let core = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &file) != 0
                || libc::setrlimit(libc::RLIMIT_CORE, &core) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("launch native SSH diagnostic {binary}"))?;
    let waited = (|| -> Result<std::process::ExitStatus> {
        let mut stdin = child.stdin.take();
        if let Some(bytes) = input {
            stdin
                .as_mut()
                .context("diagnostic input unavailable")?
                .write_all(bytes)?;
        }
        if !hold_for_sftp_version {
            stdin.take();
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            // A request/response subsystem must retain its input channel until
            // the complete reply arrives. Immediate EOF can legitimately end
            // the subsystem before its queued VERSION response is flushed.
            if hold_for_sftp_version
                && stdin.is_some()
                && sftp_version_complete(&utm::read_regular(&stdout_path, 65536)?)?
            {
                stdin.take();
            }
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            ensure!(
                Instant::now() < deadline,
                "native SSH diagnostic exceeded its deadline: {binary}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    })();
    let status = match waited {
        Ok(status) => status,
        Err(error) => {
            let _ = child.kill();
            let status = child.wait();
            let stdout = utm::read_regular(&stdout_path, 65536).unwrap_or_default();
            let stderr = utm::read_regular(&stderr_path, 65536).unwrap_or_default();
            execution_diagnostic(
                "bounded execution failure",
                &Execution {
                    success: false,
                    status: format!("{status:?}"),
                    stdout,
                    stderr,
                },
            );
            return Err(error);
        }
    };
    Ok(Execution {
        success: status.success(),
        status: status.to_string(),
        stdout: utm::read_regular(&stdout_path, 65536)?,
        stderr: utm::read_regular(&stderr_path, 65536)?,
    })
}
fn run(root: &Path, binary: &str, args: &[&str]) -> Result<Vec<u8>> {
    let value = execute(
        root,
        binary,
        &args.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
        &[],
        None,
    )?;
    ensure!(
        value.success,
        "native diagnostic failed: {binary}: {}",
        String::from_utf8_lossy(&value.stderr)
    );
    Ok(value.stdout)
}
fn read_json(path: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&utm::read_regular(
        path,
        storage::MAX_STATE,
    )?)?)
}
fn pristine(root: &Path) -> Result<()> {
    let links: Vec<Value> =
        serde_json::from_slice(&run(root, "/usr/sbin/ip", &["-j", "-d", "link", "show"])?)?;
    for link in links {
        let name = link["ifname"].as_str().context("link name unavailable")?;
        let kind = match name {
            "lo" => None,
            "tunl0" => Some("ipip"),
            "sit0" => Some("sit"),
            "gre0" => Some("gre"),
            "gretap0" => Some("gretap"),
            "erspan0" => Some("erspan"),
            "ip6tnl0" => Some("ip6tnl"),
            "ip6gre0" => Some("ip6gre"),
            "ip6gretap0" => Some("ip6gretap"),
            "ip6erspan0" => Some("ip6erspan"),
            _ => bail!("unexpected interface in SSH child namespace: {name}"),
        };
        ensure!(
            !link["flags"]
                .as_array()
                .is_some_and(|v| v.iter().any(|f| f == "UP"))
                && !link["ifalias"].as_str().is_some_and(|v| !v.is_empty())
                && kind.map_or(link["link_type"] == "loopback", |k| link["linkinfo"]
                    ["info_kind"]
                    == k),
            "SSH child namespace is already configured"
        );
    }
    Ok(())
}
fn client(root: &Path, identity: &Path, user: &str, address: &str) -> Vec<String> {
    vec![
        "-F".into(),
        "/dev/null".into(),
        "-T".into(),
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        "IdentitiesOnly=yes".into(),
        "-o".into(),
        "StrictHostKeyChecking=yes".into(),
        "-o".into(),
        format!("UserKnownHostsFile={}", root.join("known_hosts").display()),
        "-o".into(),
        "GlobalKnownHostsFile=/dev/null".into(),
        "-o".into(),
        "ConnectionAttempts=1".into(),
        "-o".into(),
        "ConnectTimeout=5".into(),
        "-o".into(),
        "LogLevel=ERROR".into(),
        "-i".into(),
        identity.to_string_lossy().into_owned(),
        format!("{user}@{address}"),
    ]
}
fn login(root: &Path, identity: &Path, user: &str, address: &str) -> Result<Execution> {
    let mut args = client(root, identity, user, address);
    args.push("printf AEGIS_SSH_AUTHENTICATED".into());
    execute(root, "/usr/bin/ssh", &args, &[], None)
}
fn require_login(root: &Path, identity: &Path, address: &str, label: &str) -> Result<()> {
    let result = login(root, identity, "admin", address)?;
    ensure!(
        result.success && result.stdout == b"AEGIS_SSH_AUTHENTICATED",
        "SSH login failed ({label}): {}",
        String::from_utf8_lossy(&result.stderr)
    );
    println!("PASS authenticated managed SSH: {label}");
    Ok(())
}
fn owned(root: &Path) -> Result<(Value, ssh_scope::Scope, PathBuf)> {
    let namespace = fs::metadata("/proc/self/ns/net")?.ino();
    let journal = PathBuf::from(format!("/run/aegis/advanced/net-{namespace}"));
    let state = read_json(&journal.join("owned.json"))?;
    ensure!(
        state["root"].as_str() == root.to_str(),
        "SSH receipt root differs"
    );
    let process = state["processes"]
        .as_array()
        .context("no owned processes")?
        .iter()
        .find(|v| v["id"] == ssh::SERVICE_ID)
        .context("no owned SSH listener")?;
    let scope = serde_json::from_value(process["ssh_scope"].clone())?;
    Ok((state, scope, journal))
}
fn process_running(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| {
            s.rsplit_once(") ")
                .map(|(_, tail)| !tail.starts_with('Z') && !tail.starts_with('X'))
        })
        .unwrap_or(false)
}
fn wait_dead(pid: u32) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while process_running(pid) {
        ensure!(
            Instant::now() < deadline,
            "owned SSH descendant remained live"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}
struct Cleanup {
    services: PathBuf,
}
impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Err(error) = advanced::stop_owned(&self.services) {
            eprintln!("SSH diagnostic owned cleanup failed: {error}");
        }
    }
}
struct ScopedChild {
    child: Child,
    scope: ssh_scope::Scope,
}
impl Drop for ScopedChild {
    fn drop(&mut self) {
        let _ = ssh_scope::kill_owned(&self.scope);
        if !self.child.try_wait().ok().flatten().is_some() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}
fn scoped_child(scope: &ssh_scope::Scope) -> Result<ScopedChild> {
    let entry = ssh_scope::entry(scope)?;
    let fd = entry.as_raw_fd();
    let mut command = Command::new("/bin/sleep");
    command
        .arg("120")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            ssh_scope::enter_fd(fd)
        });
    }
    let child = ScopedChild {
        child: command.spawn()?,
        scope: scope.clone(),
    };
    ensure!(
        ssh_scope::contains(scope, child.child.id())?,
        "child did not join exact SSH scope"
    );
    Ok(child)
}
fn scope_recovery(services: &Path, original: &Value, journal: &Path) -> Result<()> {
    let p: Policy = serde_json::from_value(original["policy"].clone())?;
    let fingerprint = original["fingerprint"]
        .as_str()
        .context("no generation identity")?;
    let generation = services
        .join("generations")
        .join(format!("g-{}", &fingerprint[..20]));
    let service = ssh::compile(&p, &generation)?
        .context("SSH recovery generation is empty")?
        .service;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_string();
    let namespace = fs::metadata("/proc/self/ns/net")?.ino();
    let mut candidate = original.clone();
    candidate["processes"] = json!([]);
    for missing_scope in [false, true] {
        let token = hex::encode(rand::random::<[u8; 32]>());
        let birth = journal.join(format!("birth-{token}.bin"));
        storage::atomic_bytes(&birth, b"")?;
        let intent = json!({"token":token,"boot":boot,"netns":namespace,"generation":fingerprint,
            "service":service,"executable":fs::canonicalize("/usr/sbin/sshd")?,
            "launcher":fs::read_link("/proc/self/exe")?,"expected_uid":0,"ssh_scope":Value::Null});
        let mut pending = json!({"version":1,"previous":Value::Null,"candidate":candidate,"phase":"applying",
            "commands_completed":0,"command_intent":Value::Null,"starting":intent});
        storage::atomic_json(&journal.join("pending.json"), &pending)?;
        let scope = ssh_scope::create(&token, &boot, namespace)?;
        if !missing_scope {
            pending["starting"]["ssh_scope"] = serde_json::to_value(&scope)?;
            storage::atomic_json(&journal.join("pending.json"), &pending)?;
        }
        let child = scoped_child(&scope)?;
        let mut forged = scope.clone();
        forged.inode = forged.inode.saturating_add(1);
        ensure!(
            ssh_scope::kill_owned(&forged).is_err() && process_running(child.child.id()),
            "forged SSH scope inode was allowed to withdraw a live child"
        );
        if missing_scope {
            ensure!(
                advanced::recover(services).is_err() && process_running(child.child.id()),
                "recovery adopted an occupied SSH scope without inode authority"
            );
            ssh_scope::kill_owned(&scope)?;
            advanced::recover(services)?;
            println!("PASS unrecorded occupied SSH scope refused; exact recorded cleanup retained");
        } else {
            // This deliberately models a crash during the separate pre-exec
            // birth write. No PID from those incomplete bytes may be adopted.
            storage::atomic_bytes(&birth, b"partial-birth")?;
            ensure!(
                advanced::startup_recovery_pending()?,
                "pending SSH launch was hidden"
            );
            advanced::recover(services)?;
            wait_dead(child.child.id())?;
            println!("PASS inode-bound SSH startup recovery with an incomplete birth receipt");
        }
        ensure!(
            !advanced::startup_recovery_pending()?
                && !ssh_scope::contains(&scope, child.child.id())?,
            "SSH recovery left a scope or pending intent"
        );
        drop(child);
    }
    Ok(())
}
fn password_login(root: &Path, identity: &Path, password: &str) -> Result<Execution> {
    let password_file = root.join("askpass-secret");
    storage::atomic_bytes(&password_file, password.as_bytes())?;
    // Durable state is intentionally noexec. Only this disposable private
    // helper lives on executable /run; the password remains a private data file.
    let helper = tempfile::Builder::new()
        .prefix("aegis-ssh-askpass-")
        .tempdir_in("/run")?;
    let askpass = helper.path().join("askpass");
    storage::atomic_bytes(
        &askpass,
        format!("#!/bin/sh\nexec /bin/cat '{}'\n", password_file.display()).as_bytes(),
    )?;
    fs::set_permissions(&askpass, fs::Permissions::from_mode(0o700))?;
    let mut args = client(root, identity, "admin", ADDRESS);
    for argument in &mut args {
        if argument == "BatchMode=yes" {
            *argument = "BatchMode=no".into();
        }
    }
    let target = args.pop().context("SSH target missing")?;
    args.extend([
        "-o".into(),
        "PreferredAuthentications=password".into(),
        "-o".into(),
        "PubkeyAuthentication=no".into(),
        "-o".into(),
        "NumberOfPasswordPrompts=1".into(),
        target,
        "printf AEGIS_SSH_AUTHENTICATED".into(),
    ]);
    execute(
        root,
        "/usr/bin/ssh",
        &args,
        &[
            ("SSH_ASKPASS", askpass.to_str().context("askpass path")?),
            ("SSH_ASKPASS_REQUIRE", "force"),
            ("DISPLAY", "aegis:0"),
        ],
        None,
    )
}
fn failure_logs(root: &Path) {
    if let Ok(entries) = fs::read_dir(root.join("generations")) {
        for entry in entries.flatten().take(4) {
            let path = entry.path().join("logs/management-ssh.stderr.log");
            if let Ok(bytes) = utm::read_regular(&path, 1024 * 1024) {
                let start = bytes.len().saturating_sub(4096);
                eprintln!(
                    "BOUNDED managed SSH engine diagnostic:\n{}",
                    String::from_utf8_lossy(&bytes[start..])
                );
            }
        }
    }
}

async fn exercise(root: PathBuf, controller: PathBuf, services: PathBuf) -> Result<()> {
    let client_keys = root.join("client");
    ssh::ensure_host_identity(&client_keys)?;
    let identity = client_keys.join(ssh::HOST_PRIVATE);
    let wrong_keys = root.join("wrong-client");
    ssh::ensure_host_identity(&wrong_keys)?;
    let rsa = root.join("rsa-client");
    let ec = root.join("ecdsa-client");
    run(
        &root,
        "/usr/bin/ssh-keygen",
        &[
            "-q",
            "-t",
            "rsa",
            "-b",
            "3072",
            "-N",
            "",
            "-f",
            rsa.to_str().unwrap(),
        ],
    )?;
    run(
        &root,
        "/usr/bin/ssh-keygen",
        &[
            "-q",
            "-t",
            "ecdsa",
            "-b",
            "256",
            "-N",
            "",
            "-f",
            ec.to_str().unwrap(),
        ],
    )?;
    let mut p = Policy::example();
    p.management.ssh_enabled = true;
    p.interfaces[1].addresses.push(format!("{ADDRESS6}/64"));
    p.management.ssh.authorized_keys = [
        client_keys.join(ssh::HOST_PUBLIC),
        rsa.with_extension("pub"),
        ec.with_extension("pub"),
    ]
    .iter()
    .map(|path| fs::read_to_string(path).map(|v| v.trim().to_string()))
    .collect::<std::io::Result<_>>()?;
    storage::atomic_bytes(
        &controller.join("console-password.hash"),
        &utm::read_regular(
            Path::new("/var/lib/aegis/controller/console-password.hash"),
            512,
        )?,
    )?;
    storage::atomic_bytes(&controller.join("admin-default-password"), b"1\n")?;
    let mut password_policy = p.clone();
    password_policy.management.ssh.password_authentication = true;
    ensure!(
        ssh::prepare(&controller, &password_policy, true).is_err(),
        "bootstrap password SSH was accepted"
    );
    println!("PASS bootstrap shared password cannot enable managed SSH");
    ssh::prepare(&controller, &p, true)?;
    let host_public = fs::read_to_string(controller.join(ssh::HOST_PUBLIC))?;
    let host_private_digest = storage::digest(&utm::read_regular(
        &controller.join(ssh::HOST_PRIVATE),
        ssh::MAX_HOST_KEY_BYTES,
    )?);
    storage::atomic_bytes(
        &root.join("known_hosts"),
        format!("{ADDRESS},{ADDRESS6} {}\n", host_public.trim()).as_bytes(),
    )?;
    advanced::preflight(&p.advanced, &p, &services, true)?;
    advanced::apply(&p.advanced, &p, &services)?;
    let (state, scope, journal) = owned(&services)?;
    let listener = state["processes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == ssh::SERVICE_ID)
        .unwrap()["pid"]
        .as_u64()
        .unwrap() as u32;
    ensure!(
        ssh::listener_ready(listener, &[ADDRESS.parse::<IpAddr>()?, ADDRESS6.parse()?])?,
        "exact dual-family listener ownership failed"
    );
    ensure!(
        !ssh::listener_ready(listener, &[ADDRESS.parse()?])?,
        "SSH readiness accepted an unconfigured extra listener"
    );
    let mut malformed = p.clone();
    let original_ec = fs::read_to_string(ec.with_extension("pub"))?;
    let mut fields = original_ec.split_whitespace();
    let algorithm = fields.next().context("EC public type missing")?;
    let mut wire = STANDARD.decode(fields.next().context("EC public data missing")?)?;
    ensure!(wire.len() >= 65, "EC wire point missing");
    let point_start = wire.len() - 64;
    wire[point_start..].fill(0xff); // coordinates exceed the P-256 field
    malformed.management.ssh.authorized_keys =
        vec![format!("{algorithm} {}", STANDARD.encode(wire))];
    ssh::validate(&malformed.management.ssh, true)?;
    ensure!(
        advanced::preflight(&malformed.advanced, &malformed, &services, true).is_err(),
        "native key preflight accepted an invalid ECDSA curve point"
    );
    ensure!(
        ssh::listener_ready(listener, &[ADDRESS.parse()?, ADDRESS6.parse()?])?,
        "invalid key preflight disturbed the previous managed listener"
    );
    println!("PASS invalid ECDSA point refused before withdrawing the active SSH generation");
    for (key, label) in [
        (&identity, "Ed25519 / IPv4"),
        (&rsa, "RSA-SHA2 3072 / IPv4"),
        (&ec, "ECDSA P-256 / IPv4"),
    ] {
        require_login(&root, key, ADDRESS, label)?;
    }
    require_login(&root, &identity, ADDRESS6, "Ed25519 / IPv6")?;
    ensure!(
        !login(&root, &identity, "root", ADDRESS)?.success,
        "root username was allowed"
    );
    ensure!(
        !login(&root, &wrong_keys.join(ssh::HOST_PRIVATE), "admin", ADDRESS)?.success,
        "unconfigured public key was allowed"
    );
    require_login(
        &root,
        &identity,
        ADDRESS,
        "positive control after root/wrong-key refusals",
    )?;
    println!("PASS root username and unconfigured key are rejected by native authentication");
    let generation = services.join("generations").join(format!(
        "g-{}",
        &state["fingerprint"].as_str().unwrap()[..20]
    ));
    let config = generation.join("ssh/sshd_config");
    let settings = String::from_utf8(run(
        &root,
        "/usr/sbin/sshd",
        &["-T", "-f", config.to_str().unwrap()],
    )?)?;
    for setting in [
        "allowusers admin",
        "denyusers root",
        "disableforwarding yes",
        "allowtcpforwarding no",
        "allowagentforwarding no",
        "allowstreamlocalforwarding no",
        "permittunnel no",
        "x11forwarding no",
        "permituserrc no",
        "permituserenvironment no",
        "passwordauthentication no",
        "usepam no",
    ] {
        ensure!(
            settings.lines().any(|line| line == setting),
            "native SSH configuration omitted {setting}"
        );
    }
    let mut forward = client(&root, &identity, "admin", ADDRESS);
    let target = forward.pop().unwrap();
    forward.extend([
        "-o".into(),
        "ExitOnForwardFailure=yes".into(),
        "-R".into(),
        "127.0.0.1:40222:192.168.50.1:22".into(),
        target,
        "printf FORWARD_ALLOWED".into(),
    ]);
    ensure!(
        !execute(&root, "/usr/bin/ssh", &forward, &[], None)?.success,
        "remote TCP forwarding was permitted"
    );
    println!("PASS native closed forwarding configuration and actual remote TCP-forward refusal");
    let mut sftp = client(&root, &identity, "admin", ADDRESS);
    let target = sftp.pop().unwrap();
    sftp.extend(["-s".into(), target, "sftp".into()]);
    let early_eof = execute(
        &root,
        "/usr/bin/ssh",
        &sftp,
        &[],
        Some(&[0, 0, 0, 5, 1, 0, 0, 0, 3]),
    )?;
    execution_diagnostic("SFTP immediate-EOF control", &early_eof);
    let sftp = execute_with_sftp_handshake(
        &root,
        "/usr/bin/ssh",
        &sftp,
        &[],
        Some(&[0, 0, 0, 5, 1, 0, 0, 0, 3]),
        true,
    )?;
    execution_diagnostic("SFTP retained-input VERSION handshake", &sftp);
    ensure!(
        sftp.success && sftp_version_complete(&sftp.stdout)?,
        "native internal SFTP negotiation failed"
    );
    let mut pty = client(&root, &identity, "admin", ADDRESS);
    pty[2] = "-tt".into();
    pty.push("test -t 0 && printf AEGIS_PTY".into());
    let pty = execute(&root, "/usr/bin/ssh", &pty, &[], None)?;
    ensure!(
        pty.success && pty.stdout.windows(9).any(|v| v == b"AEGIS_PTY"),
        "native SSH pseudo-terminal unavailable"
    );
    println!("PASS native internal SFTP version3 and administrator pseudo-terminal");
    let detached = root.join("detached.pid");
    let mut args = client(&root, &identity, "admin", ADDRESS);
    args.push(format!("/bin/busybox setsid /bin/sh -c 'echo $$ > \"$1\"; exec /bin/sleep 120' aegis-ssh-detached '{}' >/dev/null 2>&1 </dev/null &",detached.display()));
    ensure!(
        execute(&root, "/usr/bin/ssh", &args, &[], None)?.success,
        "detached SSH session launch failed"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while !detached.is_file() {
        ensure!(
            Instant::now() < deadline,
            "detached SSH session did not report its PID"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let pid = fs::read_to_string(&detached)?.trim().parse::<u32>()?;
    ensure!(
        pid > 1
            && unsafe { libc::getsid(pid as i32) } == pid as i32
            && ssh_scope::contains(&scope, pid)?,
        "detached session escaped its owned cgroup"
    );
    advanced::stop_owned(&services)?;
    wait_dead(pid)?;
    wait_dead(listener)?;
    ensure!(
        !ssh_scope::contains(&scope, pid)?,
        "stopped SSH scope remained"
    );
    println!("PASS disable withdraws both listener and detached setsid session");
    let authentication = AuthService::new(Path::new("/var/lib/aegis/controller"), true);
    let rotated = format!("Aegis-native-ssh-{:016x}", rand::random::<u64>());
    authentication
        .change_password("aegis".into(), rotated.clone())
        .await
        .map_err(|_| anyhow::anyhow!("supported shared credential rotation failed"))?;
    storage::atomic_bytes(
        &controller.join("console-password.hash"),
        &utm::read_regular(
            Path::new("/var/lib/aegis/controller/console-password.hash"),
            512,
        )?,
    )?;
    fs::remove_file(controller.join("admin-default-password"))?;
    ensure!(
        ssh::password_ready(&controller, true)?,
        "rotated password not synchronized with native shadow"
    );
    p = password_policy;
    ssh::prepare(&controller, &p, true)?;
    advanced::preflight(&p.advanced, &p, &services, true)?;
    advanced::apply(&p.advanced, &p, &services)?;
    let password = password_login(&root, &identity, &rotated)?;
    ensure!(
        password.success && password.stdout == b"AEGIS_SSH_AUTHENTICATED",
        "rotated shared password login failed"
    );
    ensure!(
        !password_login(&root, &identity, "aegis")?.success,
        "bootstrap password remained accepted"
    );
    println!(
        "PASS supported shared-password rotation, native password login and old-password refusal"
    );
    advanced::stop_owned(&services)?;
    let rt = runtime::Runtime::open(&controller, false, "/unused/nft".into())?;
    p.revision = rt.snapshot()?.policy.revision;
    let transaction = rt.replace_policy(p.clone(), p.revision)?;
    rt.confirm(
        transaction["commit_id"]
            .as_str()
            .context("no confirmation identity")?,
    )?;
    drop(rt);
    let backup_password = format!("Aegis-native-backup-{:016x}", rand::random::<u64>());
    let encrypted = backup::export_encrypted(&controller, &backup_password)?;
    ensure!(
        backup::inspect_encrypted(&encrypted, &backup_password)?.includes_ssh_host_identity,
        "backup omitted host identity"
    );
    fs::remove_dir_all(controller.join("ssh-authority"))?;
    ssh::ensure_host_identity(&controller)?;
    ensure!(
        fs::read_to_string(controller.join(ssh::HOST_PUBLIC))? != host_public,
        "fixture identity did not change before restore"
    );
    let restore = backup::stage_restore(&controller, &encrypted, &backup_password, false)?;
    backup::commit_restore(
        &controller,
        restore.id.as_deref().context("no restore identity")?,
    )?;
    ensure!(
        fs::read_to_string(controller.join(ssh::HOST_PUBLIC))? == host_public,
        "encrypted restore changed original SSH host identity"
    );
    let restored: runtime::Snapshot = serde_json::from_slice(&utm::read_regular(
        &controller.join("state.json"),
        storage::MAX_STATE,
    )?)?;
    p = restored.policy;
    // Force actual post-restore hydration, rather than reconnecting with a
    // native key left over from before the encrypted bank exchange.
    ensure!(
        storage::digest(&utm::read_regular(
            Path::new(ssh::NATIVE_HOST_PRIVATE),
            ssh::MAX_HOST_KEY_BYTES
        )?) == host_private_digest,
        "native fixture identity changed unexpectedly before restore hydration"
    );
    fs::remove_file(ssh::NATIVE_HOST_PRIVATE)?;
    fs::remove_file(Path::new(ssh::NATIVE_HOST_PRIVATE).with_extension("pub"))?;
    ssh::prepare(&controller, &p, true)?;
    advanced::preflight(&p.advanced, &p, &services, true)?;
    advanced::apply(&p.advanced, &p, &services)?;
    require_login(
        &root,
        &identity,
        ADDRESS,
        "strict pinned host identity after encrypted restore",
    )?;
    println!("PASS encrypted backup restores exact private/public host identity and policy");
    let (restored_state, _, _) = owned(&services)?;
    advanced::stop_owned(&services)?;
    scope_recovery(&services, &restored_state, &journal)?;
    println!(
        "PASS complete managed SSH authentication, scope lifecycle and encrypted-restore gate"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "dedicated disposable appliance guest, native OpenSSH/cgroup2 and fresh child network namespace only"]
async fn guest_managed_ssh_authentication_scope_and_restore() -> Result<()> {
    ensure!(
        std::env::var("AEGIS_NATIVE_SSH_GUEST").as_deref() == Ok("1"),
        "explicit disposable SSH guest acknowledgement required"
    );
    aegis::maintenance::require_appliance()?;
    ensure!(
        fs::read_link("/proc/self/ns/net")? != fs::read_link("/proc/1/ns/net")?,
        "initial appliance namespace forbidden"
    );
    let product = read_json(Path::new("/var/lib/aegis/controller/state.json"))?;
    ensure!(
        product["policy"]["management"]["ssh_enabled"] != true,
        "product SSH must be disabled in this disposable diagnostic guest"
    );
    ensure!(
        fs::symlink_metadata(ssh::NATIVE_HOST_PRIVATE)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
        "native SSH identity already exists; refusing fixture takeover"
    );
    let root = PathBuf::from(format!("/var/lib/aegis/native-ssh-{}", std::process::id()));
    ensure!(!root.exists(), "SSH fixture path already exists");
    storage::private_dir(&root)?;
    pristine(&root)?;
    ssh_scope::preflight()?;
    for args in [
        vec!["link", "set", "lo", "up"],
        vec!["link", "add", "lan0", "type", "dummy"],
        vec!["address", "add", "192.168.50.1/24", "dev", "lan0"],
        vec![
            "-6",
            "address",
            "add",
            "2001:db8:50::1/64",
            "dev",
            "lan0",
            "nodad",
        ],
        vec!["link", "set", "lan0", "up"],
    ] {
        run(&root, "/usr/sbin/ip", &args)?;
    }
    let controller = root.join("controller");
    runtime::initialize(&controller)?;
    let services = root.join("services");
    let _cleanup = Cleanup {
        services: services.clone(),
    };
    let outcome = exercise(root, controller, services.clone()).await;
    if outcome.is_err() {
        failure_logs(&services);
    }
    outcome
}
