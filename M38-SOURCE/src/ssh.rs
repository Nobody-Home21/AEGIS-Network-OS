//! Managed administrator SSH: typed policy, persistent host identity and native
//! validation. Process and cgroup ownership are coordinated by `advanced`.
use crate::{advanced::Service, policy::Policy, storage, utm};
use anyhow::{bail, ensure, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine,
};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
};

pub const HOST_PRIVATE: &str = "ssh-authority/ssh_host_ed25519_key";
pub const HOST_PUBLIC: &str = "ssh-authority/ssh_host_ed25519_key.pub";
pub const MAX_HOST_KEY_BYTES: u64 = 4096;
pub const NATIVE_HOST_PRIVATE: &str = "/var/lib/aegis/ssh/ssh_host_ed25519_key";
pub const SERVICE_ID: &str = "management-ssh";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct SshConfig {
    pub authorized_keys: Vec<String>,
    pub password_authentication: bool,
    pub login_grace_seconds: u16,
    pub max_auth_tries: u8,
    pub max_sessions: u8,
    pub max_startups: u16,
    pub client_alive_interval_seconds: u16,
    pub client_alive_count_max: u8,
}
impl Default for SshConfig {
    fn default() -> Self {
        Self {
            authorized_keys: vec![],
            password_authentication: false,
            login_grace_seconds: 30,
            max_auth_tries: 3,
            max_sessions: 4,
            max_startups: 10,
            client_alive_interval_seconds: 60,
            client_alive_count_max: 3,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CompiledSsh {
    pub files: BTreeMap<String, String>,
    pub service: Service,
    pub listen_addresses: Vec<IpAddr>,
}

struct Wire<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Wire<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
    fn number(&mut self) -> Result<u32> {
        let end = self
            .offset
            .checked_add(4)
            .context("SSH wire length overflow")?;
        let bytes = self
            .bytes
            .get(self.offset..end)
            .context("truncated SSH wire integer")?;
        self.offset = end;
        Ok(u32::from_be_bytes(bytes.try_into()?))
    }
    fn string(&mut self) -> Result<&'a [u8]> {
        let length = self.number()? as usize;
        let end = self
            .offset
            .checked_add(length)
            .context("SSH wire length overflow")?;
        let value = self
            .bytes
            .get(self.offset..end)
            .context("truncated SSH wire string")?;
        self.offset = end;
        Ok(value)
    }
    fn end(&self) -> Result<()> {
        ensure!(
            self.offset == self.bytes.len(),
            "unexpected SSH key trailer"
        );
        Ok(())
    }
}
fn wire_string(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u32).to_be_bytes());
    output.extend_from_slice(value);
}
fn public_blob(key: &[u8]) -> Vec<u8> {
    let mut result = Vec::new();
    wire_string(&mut result, b"ssh-ed25519");
    wire_string(&mut result, key);
    result
}
fn fingerprint(blob: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, blob);
    format!("SHA256:{}", STANDARD_NO_PAD.encode(digest.as_ref()))
}
fn positive_integer(bytes: &[u8]) -> Result<&[u8]> {
    ensure!(
        !bytes.is_empty() && bytes[0] & 0x80 == 0,
        "SSH RSA integer is negative or empty"
    );
    if bytes[0] == 0 {
        ensure!(
            bytes.len() > 1 && bytes[1] & 0x80 != 0,
            "SSH RSA integer has noncanonical padding"
        );
        Ok(&bytes[1..])
    } else {
        Ok(bytes)
    }
}
#[derive(Clone, Debug)]
struct ParsedKey {
    algorithm: String,
    canonical: String,
    fingerprint: String,
}
fn parse_public(value: &str) -> Result<ParsedKey> {
    ensure!(
        !value.is_empty() && value.len() <= 8192 && !value.chars().any(char::is_control),
        "SSH public keys must be single printable lines of at most 8192 bytes"
    );
    let mut words = value.split_whitespace();
    let algorithm = words.next().context("SSH public key type missing")?;
    let encoded = words.next().context("SSH public key data missing")?;
    let comment = words.collect::<Vec<_>>().join(" ");
    ensure!(
        comment.len() <= 128 && comment.is_ascii(),
        "SSH public key comment exceeds 128 ASCII bytes"
    );
    let blob = STANDARD
        .decode(encoded)
        .context("invalid SSH public key base64")?;
    ensure!(
        STANDARD.encode(&blob) == encoded,
        "SSH public key must use canonical base64"
    );
    let mut wire = Wire::new(&blob);
    ensure!(
        wire.string()? == algorithm.as_bytes(),
        "SSH public key type disagrees with its wire data"
    );
    match algorithm {
        "ssh-ed25519" => {
            let key = wire.string()?;
            ensure!(key.len() == 32 && key.iter().any(|v| *v != 0), "invalid Ed25519 public key");
        }
        "ssh-rsa" => {
            let exponent = positive_integer(wire.string()?)?;
            let modulus = positive_integer(wire.string()?)?;
            ensure!(exponent.len() <= 8, "RSA exponent is too large");
            let exponent = exponent.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b));
            ensure!(exponent >= 3 && exponent % 2 == 1, "invalid RSA exponent");
            let bits = modulus.len() * 8 - modulus[0].leading_zeros() as usize;
            ensure!((3072..=8192).contains(&bits) && modulus.last().is_some_and(|b| b & 1 == 1),
                "SSH RSA keys require an odd 3072–8192-bit modulus");
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
            let curve = algorithm.strip_prefix("ecdsa-sha2-").unwrap();
            ensure!(wire.string()? == curve.as_bytes(), "SSH ECDSA curve does not match its type");
            let point = wire.string()?;
            let size = match curve { "nistp256" => 65, "nistp384" => 97, _ => 133 };
            ensure!(point.len() == size && point[0] == 4 && point[1..].iter().any(|b| *b != 0),
                "SSH ECDSA key needs a complete uncompressed curve point");
        }
        _ => bail!("SSH accepts Ed25519, RSA 3072–8192 or ECDSA nistp256/384/521 public keys without per-key options"),
    }
    wire.end()?;
    Ok(ParsedKey {
        algorithm: algorithm.into(),
        canonical: format!(
            "{algorithm} {encoded}{}",
            if comment.is_empty() {
                String::new()
            } else {
                format!(" {comment}")
            }
        ),
        fingerprint: fingerprint(&blob),
    })
}

pub fn validate(c: &SshConfig, enabled: bool) -> Result<()> {
    ensure!(
        (10..=120).contains(&c.login_grace_seconds),
        "SSH login grace must be 10–120 seconds"
    );
    ensure!(
        (1..=10).contains(&c.max_auth_tries),
        "SSH authentication attempts must be 1–10"
    );
    ensure!(
        (1..=32).contains(&c.max_sessions),
        "SSH maximum sessions must be 1–32"
    );
    ensure!(
        (1..=100).contains(&c.max_startups),
        "SSH maximum unauthenticated connections must be 1–100"
    );
    ensure!(
        (10..=600).contains(&c.client_alive_interval_seconds),
        "SSH client-alive interval must be 10–600 seconds"
    );
    ensure!(
        (1..=10).contains(&c.client_alive_count_max),
        "SSH client-alive count must be 1–10"
    );
    ensure!(
        c.authorized_keys.len() <= 32
            && c.authorized_keys.iter().map(String::len).sum::<usize>() <= 65536,
        "SSH accepts at most 32 public keys and 64 KiB of key text"
    );
    let mut seen = BTreeSet::new();
    for key in &c.authorized_keys {
        ensure!(
            seen.insert(parse_public(key)?.fingerprint),
            "duplicate SSH public key"
        );
    }
    ensure!(
        !enabled || c.password_authentication || !c.authorized_keys.is_empty(),
        "Enabled SSH requires a public key or the rotated shared administrator password"
    );
    Ok(())
}

fn listeners(p: &Policy) -> Result<Vec<(String, IpAddr)>> {
    let names: BTreeSet<_> = std::iter::once(&p.management.interface)
        .chain(&p.management.additional_interfaces)
        .collect();
    let mut result = BTreeSet::new();
    for interface in p
        .effective_interfaces()
        .iter()
        .filter(|i| names.contains(&i.name))
    {
        for value in &interface.addresses {
            let address = value.parse::<ipnet::IpNet>()?.addr();
            ensure!(
                !address.is_unspecified()
                    && !address.is_multicast()
                    && !matches!(address, IpAddr::V4(v) if v == Ipv4Addr::BROADCAST)
                    && !matches!(address, IpAddr::V6(v) if v.to_ipv4_mapped().is_some()),
                "SSH management listener must be a concrete unicast address"
            );
            result.insert((interface.name.clone(), address));
        }
    }
    ensure!(
        !p.management.ssh_enabled || !result.is_empty(),
        "Enabled SSH needs an explicit address on a management interface"
    );
    Ok(result.into_iter().collect())
}
pub fn generation_inputs(p: &Policy) -> Result<Value> {
    if !p.management.ssh_enabled {
        return Ok(Value::Null);
    }
    validate(&p.management.ssh, true)?;
    Ok(
        json!({"enabled":true,"configuration":p.management.ssh,"listeners":listeners(p)?,"networks":p.management.networks}),
    )
}
pub fn compile(p: &Policy, generation: &Path) -> Result<Option<CompiledSsh>> {
    validate(&p.management.ssh, p.management.ssh_enabled)?;
    if !p.management.ssh_enabled {
        return Ok(None);
    }
    let listeners = listeners(p)?;
    ensure!(
        generation.is_absolute()
            && generation
                .to_string_lossy()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b)),
        "SSH generation directory must be an absolute configuration-safe path"
    );
    let c = &p.management.ssh;
    let config_file = generation.join("ssh/sshd_config");
    let key_file = generation.join("ssh/authorized_keys");
    let keys = c
        .authorized_keys
        .iter()
        .map(|key| parse_public(key).map(|v| v.canonical))
        .collect::<Result<Vec<_>>>()?
        .join("\n")
        + "\n";
    let listen = listeners
        .iter()
        .map(|(interface, address)| match address {
            IpAddr::V4(v) => format!("ListenAddress {v}:22\n"),
            IpAddr::V6(v) if v.is_unicast_link_local() => {
                format!("ListenAddress [{v}%{interface}]:22\n")
            }
            IpAddr::V6(v) => format!("ListenAddress [{v}]:22\n"),
        })
        .collect::<String>();
    let config = format!("# AEGIS managed administrator SSH\nPort 22\nAddressFamily any\n{listen}HostKey {NATIVE_HOST_PRIVATE}\nHostKeyAlgorithms ssh-ed25519\nPidFile {}\nAuthorizedKeysFile {}\nAuthorizedKeysCommand none\nAuthorizedPrincipalsFile none\nTrustedUserCAKeys none\nStrictModes yes\nAllowUsers admin\nDenyUsers root\n# admin is UID0; usernames above remain the exclusive login boundary.\nPermitRootLogin yes\nPermitEmptyPasswords no\nPasswordAuthentication {}\nKbdInteractiveAuthentication no\nPubkeyAuthentication {}\nPubkeyAcceptedAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521\nUsePAM no\nHostbasedAuthentication no\nIgnoreRhosts yes\nDisableForwarding yes\nAllowAgentForwarding no\nAllowTcpForwarding no\nAllowStreamLocalForwarding no\nGatewayPorts no\nPermitTunnel no\nX11Forwarding no\nPermitUserEnvironment no\nPermitUserRC no\nPermitTTY yes\nLoginGraceTime {}\nMaxAuthTries {}\nMaxSessions {}\nMaxStartups {}\nClientAliveInterval {}\nClientAliveCountMax {}\nUseDNS no\nCompression no\nPrintMotd no\nLogLevel VERBOSE\nSubsystem sftp internal-sftp\n", generation.join("ssh/sshd.pid").display(), key_file.display(), if c.password_authentication { "yes" } else { "no" }, if c.authorized_keys.is_empty() { "no" } else { "yes" }, c.login_grace_seconds, c.max_auth_tries, c.max_sessions, c.max_startups, c.client_alive_interval_seconds, c.client_alive_count_max);
    Ok(Some(CompiledSsh {
        files: BTreeMap::from([
            ("ssh/sshd_config".into(), config),
            ("ssh/authorized_keys".into(), keys),
        ]),
        service: Service {
            id: SERVICE_ID.into(),
            binary: "/usr/sbin/sshd".into(),
            arguments: vec![
                "-D".into(),
                "-e".into(),
                "-f".into(),
                config_file.to_string_lossy().into_owned(),
            ],
            check: vec![
                "-t".into(),
                "-f".into(),
                config_file.to_string_lossy().into_owned(),
            ],
        },
        listen_addresses: listeners.into_iter().map(|(_, address)| address).collect(),
    }))
}

fn encode_host(seed: &[u8; 32]) -> Result<(Vec<u8>, String)> {
    let key = Ed25519KeyPair::from_seed_unchecked(seed)
        .map_err(|_| anyhow::anyhow!("host key generation failed"))?;
    let public = public_blob(key.public_key().as_ref());
    let mut private = Vec::new();
    let check = rand::random::<u32>().to_be_bytes();
    private.extend_from_slice(&check);
    private.extend_from_slice(&check);
    wire_string(&mut private, b"ssh-ed25519");
    wire_string(&mut private, key.public_key().as_ref());
    let mut material = Vec::from(seed.as_slice());
    material.extend_from_slice(key.public_key().as_ref());
    wire_string(&mut private, &material);
    material.fill(0);
    wire_string(&mut private, b"aegis-host");
    let padding = 8 - private.len() % 8;
    private.extend((1..=padding).map(|n| n as u8));
    let mut wire = b"openssh-key-v1\0".to_vec();
    wire_string(&mut wire, b"none");
    wire_string(&mut wire, b"none");
    wire_string(&mut wire, b"");
    wire.extend_from_slice(&1u32.to_be_bytes());
    wire_string(&mut wire, &public);
    wire_string(&mut wire, &private);
    private.fill(0);
    let encoded = STANDARD.encode(&wire);
    wire.fill(0);
    let mut pem = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for chunk in encoded.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(chunk)?);
        pem.push('\n');
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    Ok((
        pem.into_bytes(),
        format!("ssh-ed25519 {} aegis-host\n", STANDARD.encode(public)),
    ))
}
fn decode_host(private: &[u8]) -> Result<String> {
    ensure!(
        private.len() <= MAX_HOST_KEY_BYTES as usize,
        "SSH host identity exceeds its bound"
    );
    let text = std::str::from_utf8(private)?.trim();
    let encoded = text
        .strip_prefix("-----BEGIN OPENSSH PRIVATE KEY-----\n")
        .and_then(|s| s.strip_suffix("\n-----END OPENSSH PRIVATE KEY-----"))
        .context("SSH host identity must be an OpenSSH Ed25519 private key")?;
    ensure!(
        encoded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=\n".contains(&b)),
        "invalid private key armor"
    );
    let mut bytes = STANDARD.decode(encoded.replace('\n', ""))?;
    let result = (|| -> Result<String> {
        let payload = bytes
            .strip_prefix(b"openssh-key-v1\0")
            .context("invalid OpenSSH key magic")?;
        let mut outer = Wire::new(payload);
        ensure!(
            outer.string()? == b"none"
                && outer.string()? == b"none"
                && outer.string()?.is_empty()
                && outer.number()? == 1,
            "SSH host identity must contain one unencrypted key"
        );
        let public = outer.string()?;
        let secret = outer.string()?;
        outer.end()?;
        ensure!(
            secret.len() % 8 == 0,
            "invalid SSH private key block length"
        );
        let mut inner = Wire::new(secret);
        ensure!(
            inner.number()? == inner.number()?,
            "SSH private key check values differ"
        );
        ensure!(
            inner.string()? == b"ssh-ed25519",
            "SSH host identity must be Ed25519"
        );
        let declared = inner.string()?;
        let material = inner.string()?;
        ensure!(
            declared.len() == 32 && material.len() == 64 && &material[32..] == declared,
            "invalid SSH host key material"
        );
        let key = Ed25519KeyPair::from_seed_unchecked(&material[..32])
            .map_err(|_| anyhow::anyhow!("invalid SSH host key seed"))?;
        ensure!(
            key.public_key().as_ref() == declared && public_blob(declared) == public,
            "SSH host public/private key mismatch"
        );
        ensure!(
            inner.string()?.len() <= 128,
            "SSH host key comment is too long"
        );
        let padding = &secret[inner.offset..];
        ensure!(
            !padding.is_empty()
                && padding.len() <= 8
                && padding
                    .iter()
                    .enumerate()
                    .all(|(i, v)| *v as usize == i + 1),
            "invalid SSH host key padding"
        );
        Ok(format!(
            "ssh-ed25519 {} aegis-host\n",
            STANDARD.encode(public)
        ))
    })();
    bytes.fill(0);
    result
}
pub fn validate_host_identity(private: &[u8], public: &[u8]) -> Result<()> {
    let derived = decode_host(private)?;
    let provided = parse_public(std::str::from_utf8(public)?.trim())?;
    ensure!(
        provided.algorithm == "ssh-ed25519"
            && provided.fingerprint == parse_public(derived.trim())?.fingerprint,
        "SSH host public/private identity differs"
    );
    Ok(())
}
fn read_private_host(path: &Path) -> Result<Vec<u8>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let parent = fs::symlink_metadata(path.parent().context("SSH host identity parent missing")?)?;
    ensure!(
        parent.is_dir()
            && !parent.file_type().is_symlink()
            && parent.uid() == unsafe { libc::geteuid() }
            && parent.mode() & 0o077 == 0,
        "SSH host identity directory must remain private and owned"
    );
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.nlink() == 1
            && metadata.mode() & 0o077 == 0
            && metadata.len() <= MAX_HOST_KEY_BYTES,
        "SSH host private identity must be one private owned regular file"
    );
    let mut bytes = Vec::new();
    file.take(MAX_HOST_KEY_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_HOST_KEY_BYTES,
        "SSH host identity exceeds its bound"
    );
    Ok(bytes)
}

pub fn ensure_host_identity(controller: &Path) -> Result<()> {
    let key = controller.join(HOST_PRIVATE);
    let public = controller.join(HOST_PUBLIC);
    match fs::symlink_metadata(&key) {
        Ok(_) => {
            let private = read_private_host(&key)?;
            let derived = decode_host(&private)?;
            match fs::symlink_metadata(&public) {
                Ok(_) => validate_host_identity(&private, &utm::read_regular(&public, 512)?)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    storage::atomic_bytes(&public, derived.as_bytes())?
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            ensure!(
                fs::symlink_metadata(&public)
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
                "orphan SSH public identity requires recovery"
            );
            storage::private_dir(key.parent().unwrap())?;
            let mut seed = [0u8; 32];
            SystemRandom::new()
                .fill(&mut seed)
                .map_err(|_| anyhow::anyhow!("SSH host entropy unavailable"))?;
            let (mut private, public_bytes) = encode_host(&seed)?;
            seed.fill(0);
            storage::atomic_bytes(&key, &private)?;
            private.fill(0);
            storage::atomic_bytes(&public, public_bytes.as_bytes())?;
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}
fn valid_hash(value: &str) -> bool {
    let p: Vec<_> = value.trim().split('$').collect();
    p.len() == 5
        && p[0].is_empty()
        && p[1] == "6"
        && p[2] == "rounds=100000"
        && (1..=16).contains(&p[3].len())
        && p[4].len() == 86
        && p[3..].iter().all(|v| {
            v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"./".contains(&b))
        })
}
pub fn password_ready(controller: &Path, live: bool) -> Result<bool> {
    match fs::symlink_metadata(controller.join("admin-default-password")) {
        Ok(_) => return Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let hash = match utm::read_regular(&controller.join("console-password.hash"), 512) {
        Ok(v) => v,
        Err(_) => return Ok(false),
    };
    let hash = std::str::from_utf8(&hash)?.trim();
    if !valid_hash(hash) {
        return Ok(false);
    }
    if !live {
        return Ok(true);
    }
    crate::maintenance::require_appliance()?;
    let shadow = utm::read_regular(Path::new("/etc/shadow"), 65536)?;
    let shadow = std::str::from_utf8(&shadow)?;
    let admin: Vec<_> = shadow.lines().filter(|l| l.starts_with("admin:")).collect();
    let root: Vec<_> = shadow.lines().filter(|l| l.starts_with("root:")).collect();
    Ok(admin.len() == 1
        && root.len() == 1
        && admin[0].split(':').nth(1) == Some(hash)
        && root[0]
            .split(':')
            .nth(1)
            .is_some_and(|v| v.starts_with('!') || v.starts_with('*')))
}
pub fn prepare(controller: &Path, p: &Policy, live: bool) -> Result<()> {
    validate(&p.management.ssh, p.management.ssh_enabled)?;
    if !p.management.ssh_enabled {
        return Ok(());
    }
    listeners(p)?;
    if p.management.ssh.password_authentication {
        ensure!(
            password_ready(controller, live)?,
            "Rotate and synchronize the shared administrator password before enabling password SSH"
        );
    }
    // Offline policy previews do not create host identity or inspect host SSH.
    if !live {
        return Ok(());
    }
    crate::maintenance::require_appliance()?;
    ensure_host_identity(controller)?;
    let mut private = read_private_host(&controller.join(HOST_PRIVATE))?;
    let public = utm::read_regular(&controller.join(HOST_PUBLIC), 512)?;
    validate_host_identity(&private, &public)?;
    let native = Path::new(NATIVE_HOST_PRIVATE);
    let changed = match fs::symlink_metadata(native) {
        Ok(_) => read_private_host(native)? != private,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(error) => return Err(error.into()),
    };
    if changed {
        ensure!(
            !crate::advanced::startup_recovery_pending()?,
            "Recover the interrupted service launch before replacing SSH host identity"
        );
        let observed = crate::advanced::status(
            &p.advanced,
            p,
            &crate::extensions::advanced_paths(controller, true),
            true,
        )?;
        // An exited listener can still have live sessions in its owned scope.
        // Only a completed explicit stop (or a never-applied service) permits
        // identity replacement; ambiguous ownership is never treated as idle.
        ensure!(
            observed["services"].as_array().is_some_and(|rows| rows
                .iter()
                .any(|r| r["id"] == SERVICE_ID && r["state"] == "not_applied")),
            "Stop the owned SSH service and sessions before replacing its host identity"
        );
    }
    storage::private_dir(native.parent().unwrap())?;
    storage::atomic_bytes(native, &private)?;
    private.fill(0);
    storage::atomic_bytes(&native.with_extension("pub"), &public)?;
    Ok(())
}
pub fn native_preflight(p: &Policy, generation: &Path) -> Result<()> {
    let Some(compiled) = compile(p, generation)? else {
        return Ok(());
    };
    let path = generation.join("ssh/authorized_keys");
    ensure!(
        utm::read_regular(&path, 65537)? == compiled.files["ssh/authorized_keys"].as_bytes(),
        "SSH authorized keys changed after compilation"
    );
    if p.management.ssh.authorized_keys.is_empty() {
        return Ok(());
    }
    let output = utm::run_native(
        Path::new("/usr/bin/ssh-keygen"),
        &[
            "-l".into(),
            "-E".into(),
            "sha256".into(),
            "-f".into(),
            path.to_string_lossy().into_owned(),
        ],
        10,
    )?;
    let found: BTreeSet<_> = std::str::from_utf8(&output)?
        .lines()
        .filter_map(|l| l.split_whitespace().nth(1))
        .map(str::to_owned)
        .collect();
    let expected: BTreeSet<_> = p
        .management
        .ssh
        .authorized_keys
        .iter()
        .map(|k| parse_public(k).map(|k| k.fingerprint))
        .collect::<Result<_>>()?;
    ensure!(
        found == expected,
        "native SSH validation rejected or skipped a configured public key"
    );
    Ok(())
}

fn decode_socket_address(value: &str, ipv6: bool) -> Result<Option<IpAddr>> {
    let (encoded, port) = value
        .split_once(':')
        .context("invalid kernel SSH socket address")?;
    if port != "0016" {
        return Ok(None);
    }
    if !ipv6 {
        ensure!(encoded.len() == 8, "invalid kernel IPv4 socket");
        return Ok(Some(
            Ipv4Addr::from(u32::from_str_radix(encoded, 16)?.to_ne_bytes()).into(),
        ));
    }
    ensure!(encoded.len() == 32, "invalid kernel IPv6 socket");
    let mut address = [0u8; 16];
    for (i, chunk) in encoded.as_bytes().chunks_exact(8).enumerate() {
        address[i * 4..i * 4 + 4]
            .copy_from_slice(&u32::from_str_radix(std::str::from_utf8(chunk)?, 16)?.to_ne_bytes());
    }
    Ok(Some(Ipv6Addr::from(address).into()))
}
pub fn listener_ready(pid: u32, addresses: &[IpAddr]) -> Result<bool> {
    ensure!(
        pid > 1 && !addresses.is_empty(),
        "SSH listener readiness needs a native PID and concrete addresses"
    );
    let mut owned = BTreeSet::new();
    let mut count = 0;
    for entry in fs::read_dir(format!("/proc/{pid}/fd"))? {
        count += 1;
        ensure!(
            count <= 8192,
            "SSH listener descriptor inventory exceeded its bound"
        );
        if let Ok(target) = fs::read_link(entry?.path()) {
            if let Some(inode) = target
                .to_str()
                .and_then(|s| s.strip_prefix("socket:["))
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.parse::<u64>().ok())
            {
                owned.insert(inode);
            }
        }
    }
    let mut observed: BTreeMap<IpAddr, usize> = BTreeMap::new();
    for (file, v6) in [("tcp", false), ("tcp6", true)] {
        let file = fs::File::open(format!("/proc/{pid}/net/{file}"))?;
        let mut bytes = Vec::new();
        file.take(8 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= 8 * 1024 * 1024,
            "kernel TCP inventory exceeds the SSH readiness bound"
        );
        for line in std::str::from_utf8(&bytes)?.lines().skip(1) {
            let columns: Vec<_> = line.split_whitespace().collect();
            if columns.len() < 10 || columns[3] != "0A" {
                continue;
            }
            if !columns[9]
                .parse::<u64>()
                .is_ok_and(|inode| owned.contains(&inode))
            {
                continue;
            }
            if let Some(address) = decode_socket_address(columns[1], v6)? {
                *observed.entry(address).or_default() += 1;
            }
        }
    }
    let mut expected = BTreeMap::new();
    for address in addresses {
        *expected.entry(*address).or_insert(0usize) += 1;
    }
    Ok(observed == expected)
}

pub fn backup_bound(name: &str) -> Option<u64> {
    match name {
        HOST_PRIVATE => Some(MAX_HOST_KEY_BYTES),
        HOST_PUBLIC => Some(512),
        _ => None,
    }
}
pub fn export_backup(controller: &Path, p: &Policy) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut files = BTreeMap::new();
    for name in [HOST_PRIVATE, HOST_PUBLIC] {
        match fs::symlink_metadata(controller.join(name)) {
            Ok(_) => {
                files.insert(
                    name.into(),
                    if name == HOST_PRIVATE {
                        read_private_host(&controller.join(name))?
                    } else {
                        utm::read_regular(&controller.join(name), backup_bound(name).unwrap())?
                    },
                );
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    validate_backup(&files, p)?;
    Ok(files)
}
pub fn validate_backup(files: &BTreeMap<String, Vec<u8>>, p: &Policy) -> Result<()> {
    let private = files.get(HOST_PRIVATE);
    let public = files.get(HOST_PUBLIC);
    ensure!(
        private.is_some() == public.is_some(),
        "SSH backup host identity is incomplete"
    );
    ensure!(
        !p.management.ssh_enabled || private.is_some(),
        "Enabled SSH backup lacks its persistent host identity"
    );
    if let (Some(private), Some(public)) = (private, public) {
        validate_host_identity(private, public)?;
    }
    Ok(())
}
pub fn status(controller: &Path, p: &Policy, live: bool) -> Result<Value> {
    validate(&p.management.ssh, p.management.ssh_enabled)?;
    let host_key = match (
        read_private_host(&controller.join(HOST_PRIVATE)),
        utm::read_regular(&controller.join(HOST_PUBLIC), 512),
    ) {
        (Ok(private), Ok(public)) => {
            validate_host_identity(&private, &public)?;
            let public = std::str::from_utf8(&public)?.trim();
            let parsed = parse_public(public)?;
            json!({"available":true,"fingerprint":parsed.fingerprint,"public_key":public})
        }
        _ => json!({"available":false,"fingerprint":Value::Null,"public_key":Value::Null}),
    };
    let service = if live {
        crate::advanced::status(
            &p.advanced,
            p,
            &crate::extensions::advanced_paths(controller, true),
            true,
        )?["services"]
            .as_array()
            .and_then(|rows| rows.iter().find(|r| r["id"] == SERVICE_ID))
            .cloned()
            .unwrap_or(json!({"state":"disabled"}))
    } else {
        json!({"state":if p.management.ssh_enabled { "not_observed" } else { "disabled" }})
    };
    Ok(
        json!({"enabled":p.management.ssh_enabled,"config":p.management.ssh,"live":live,"host_key":host_key,"service":service,"password_ready":password_ready(controller,live).unwrap_or(false),"listeners":if p.management.ssh_enabled {listeners(p)?} else {vec![]},"port":22,"username":"admin","root_username_allowed":false,"forwarding_allowed":false,"native_login_qualified":false}),
    )
}
