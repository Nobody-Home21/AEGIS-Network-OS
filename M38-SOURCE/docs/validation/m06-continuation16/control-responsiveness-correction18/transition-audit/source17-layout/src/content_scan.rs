//! Complete-object ICAP antivirus broker. Original response bytes are withheld
//! until the scanner returns a positive clean verdict for the complete object.
//! Timeouts, malformed protocols, partial objects, encrypted/limit alerts and
//! unavailable signatures are blocking outcomes, never implicit clean results.
use crate::{
    storage,
    utm::{self, UtmConfig, UtmPaths},
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UnixStream},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};

#[path = "archive_inspect.rs"]
mod archive_inspect;

const MAX_HEADER: usize = 64 * 1024;
const MAX_LINE: usize = 8192;
const MAX_CLAMD_REPLY: usize = 4096;
const MAX_REDIS_REPLY: usize = 4096;
const EVENT_LIMIT: u64 = 4 * 1024 * 1024;
static EVENT_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Clean,
    Malware,
    Unscannable,
    LimitExceeded,
    ScannerUnavailable,
    PolicyBlocked,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanResult {
    pub verdict: Verdict,
    pub object_sha256: String,
    pub bytes: u64,
    pub reason: String,
    pub signature: Option<String>,
    pub engine_identity: Option<String>,
    pub policy_digest: String,
    pub scanned_at: u64,
    pub cache_hit: bool,
}
impl ScanResult {
    pub fn allowed(&self) -> bool {
        self.verdict == Verdict::Clean
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ObjectContext {
    pub complete: bool,
    pub http_status: u16,
    pub content_encoding: String,
    pub content_range: bool,
    pub declared_length: Option<u64>,
}
impl Default for ObjectContext {
    fn default() -> Self {
        Self {
            complete: true,
            http_status: 200,
            content_encoding: "identity".into(),
            content_range: false,
            declared_length: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineIdentity {
    pub version: String,
    pub signature_generation: u64,
    pub signature_timestamp: u64,
    pub identity_digest: String,
}
pub fn parse_engine_identity(reply: &str, now: u64, max_age_hours: u16) -> Result<EngineIdentity> {
    let s = reply.trim_end_matches(['\0', '\n', '\r']);
    let mut parts = s.splitn(3, '/');
    let version = parts.next().context("scanner version missing")?;
    if !version.starts_with("ClamAV ")
        || version.len() > 128
        || !version.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
    {
        bail!("invalid scanner version");
    }
    let signature_generation = parts
        .next()
        .context("scanner signatures unavailable")?
        .parse::<u64>()?;
    if signature_generation == 0 {
        bail!("scanner signature generation is zero");
    }
    // The managed clamd process has TZ=UTC. Reject unknown date formats rather
    // than treating an unknown freshness state as acceptable.
    let date = parts
        .next()
        .context("scanner signature timestamp missing")?;
    let date = chrono::NaiveDateTime::parse_from_str(date, "%a %b %e %H:%M:%S %Y")
        .context("scanner signature timestamp is invalid")?;
    let signature_timestamp = u64::try_from(date.and_utc().timestamp())?;
    if signature_timestamp > now.saturating_add(300) {
        bail!("scanner signature timestamp is in the future");
    }
    if now.saturating_sub(signature_timestamp) > u64::from(max_age_hours) * 3600 {
        bail!("scanner signatures exceed configured maximum age");
    }
    Ok(EngineIdentity {
        version: version.to_owned(),
        signature_generation,
        signature_timestamp,
        identity_digest: storage::digest(s.as_bytes()),
    })
}

async fn connect_owned_unix(path: &Path, uid: u32) -> Result<UnixStream> {
    let socket = timeout(Duration::from_secs(3), UnixStream::connect(path))
        .await
        .context("local service connection timed out")??;
    let credentials = socket.peer_cred()?;
    if credentials.uid() != uid {
        bail!("local service peer identity mismatch");
    }
    Ok(socket)
}
async fn nul_reply(socket: &mut UnixStream, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    loop {
        let b = socket.read_u8().await?;
        if b == 0 {
            return Ok(bytes);
        }
        if bytes.len() >= limit {
            bail!("local service response exceeded bound");
        }
        bytes.push(b);
    }
}
pub async fn engine_identity(p: &UtmPaths, c: &UtmConfig) -> Result<EngineIdentity> {
    timeout(Duration::from_secs(5), async {
        let mut socket = connect_owned_unix(&p.clamd_socket(), utm::SCANNER_UID).await?;
        socket.write_all(b"zVERSION\0").await?;
        let reply = nul_reply(&mut socket, MAX_CLAMD_REPLY).await?;
        parse_engine_identity(
            std::str::from_utf8(&reply)?,
            crate::runtime::now(),
            c.antivirus.signature_max_age_hours,
        )
    })
    .await
    .context("scanner identity request timed out")?
}
pub fn parse_clamd_verdict(reply: &str) -> Result<(Verdict, Option<String>, String)> {
    let s = reply.trim_end_matches(['\0', '\n', '\r']);
    if s == "stream: OK" {
        return Ok((Verdict::Clean, None, "complete object scanned".into()));
    }
    if let Some(signature) = s
        .strip_prefix("stream: ")
        .and_then(|v| v.strip_suffix(" FOUND"))
    {
        if signature.is_empty()
            || signature.len() > 512
            || !signature.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
        {
            bail!("invalid antivirus signature response");
        }
        let lower = signature.to_ascii_lowercase();
        let verdict = if lower.contains("exceeded")
            || lower.contains("maxsize")
            || lower.contains("maxrecursion")
        {
            Verdict::LimitExceeded
        } else if lower.contains("encrypted") || lower.contains("broken") {
            Verdict::Unscannable
        } else {
            Verdict::Malware
        };
        return Ok((
            verdict,
            Some(signature.to_owned()),
            "antivirus inspection blocked the object".into(),
        ));
    }
    if s.ends_with(" ERROR") {
        let lower = s.to_ascii_lowercase();
        let verdict = if lower.contains("size limit") || lower.contains("limit exceeded") {
            Verdict::LimitExceeded
        } else {
            Verdict::ScannerUnavailable
        };
        return Ok((
            verdict,
            None,
            "antivirus returned an inspection error".into(),
        ));
    }
    bail!("unexpected antivirus response")
}

/// The policy identity is part of the Redis key; signature/engine changes and
/// policy changes cannot reuse an older clean verdict even before TTL expiry.
pub fn verdict_cache_key(
    object_sha256: &str,
    identity: &EngineIdentity,
    policy_digest: &str,
) -> Result<String> {
    if !valid_digest(object_sha256)
        || !valid_digest(policy_digest)
        || !valid_digest(&identity.identity_digest)
    {
        bail!("invalid verdict cache digest");
    }
    Ok(format!(
        "aegis:av:v1:{}",
        storage::digest(
            format!(
                "{object_sha256}:{}:{policy_digest}",
                identity.identity_digest
            )
            .as_bytes()
        )
    ))
}
fn valid_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn resp_command(parts: &[&[u8]]) -> Vec<u8> {
    let mut bytes = format!("*{}\r\n", parts.len()).into_bytes();
    for part in parts {
        bytes.extend_from_slice(format!("${}\r\n", part.len()).as_bytes());
        bytes.extend_from_slice(part);
        bytes.extend_from_slice(b"\r\n");
    }
    bytes
}
async fn redis_line(socket: &mut UnixStream) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let b = socket.read_u8().await?;
        if line.len() >= 128 {
            bail!("invalid Redis protocol line");
        }
        line.push(b);
        if line.ends_with(b"\r\n") {
            line.truncate(line.len() - 2);
            return Ok(line);
        }
    }
}
async fn cached_verdict(
    p: &UtmPaths,
    key: &str,
    c: &UtmConfig,
    identity: &EngineIdentity,
    sha: &str,
    bytes: u64,
    policy: &str,
) -> Option<ScanResult> {
    if !c.redis.enabled {
        return None;
    }
    let result = timeout(Duration::from_millis(500), async {
        let mut socket = connect_owned_unix(&p.redis_socket(), utm::REDIS_UID).await?;
        socket
            .write_all(&resp_command(&[b"GET", key.as_bytes()]))
            .await?;
        let line = redis_line(&mut socket).await?;
        if line == b"$-1" {
            return Ok::<Option<ScanResult>, anyhow::Error>(None);
        }
        let length = std::str::from_utf8(&line)?
            .strip_prefix('$')
            .context("Redis bulk response required")?
            .parse::<usize>()?;
        if length > MAX_REDIS_REPLY {
            bail!("Redis verdict exceeds limit");
        }
        let mut data = vec![0u8; length + 2];
        socket.read_exact(&mut data).await?;
        if &data[length..] != b"\r\n" {
            bail!("invalid Redis response terminator");
        }
        let mut verdict: ScanResult = serde_json::from_slice(&data[..length])?;
        let now = crate::runtime::now();
        if verdict.verdict != Verdict::Clean
            || verdict.object_sha256 != sha
            || verdict.bytes != bytes
            || verdict.policy_digest != policy
            || verdict.engine_identity.as_deref() != Some(&identity.identity_digest)
            || verdict.scanned_at > now
            || now - verdict.scanned_at > u64::from(c.redis.verdict_ttl_seconds)
        {
            return Ok(None);
        }
        verdict.cache_hit = true;
        Ok(Some(verdict))
    })
    .await;
    match result {
        Ok(Ok(value)) => value,
        _ => None,
    }
}
async fn cache_clean(p: &UtmPaths, key: &str, c: &UtmConfig, verdict: &ScanResult) {
    if !c.redis.enabled || !verdict.allowed() {
        return;
    }
    let _ = timeout(Duration::from_millis(500), async {
        let bytes = serde_json::to_vec(verdict)?;
        let ttl = c.redis.verdict_ttl_seconds.to_string();
        let mut socket = connect_owned_unix(&p.redis_socket(), utm::REDIS_UID).await?;
        socket
            .write_all(&resp_command(&[
                b"SET",
                key.as_bytes(),
                &bytes,
                b"EX",
                ttl.as_bytes(),
            ]))
            .await?;
        if redis_line(&mut socket).await? != b"+OK" {
            bail!("Redis cache write failed");
        }
        Ok::<(), anyhow::Error>(())
    })
    .await;
}

fn blocked_result(
    c: &UtmConfig,
    sha: String,
    bytes: u64,
    verdict: Verdict,
    reason: &str,
) -> ScanResult {
    ScanResult {
        verdict,
        object_sha256: sha,
        bytes,
        reason: reason.into(),
        signature: None,
        engine_identity: None,
        policy_digest: UtmPaths::policy_digest(c).unwrap_or_default(),
        scanned_at: crate::runtime::now(),
        cache_hit: false,
    }
}
/// Scan one already-complete bounded regular file. The broker keeps the same
/// file descriptor for fingerprinting, scanning and subsequent delivery.
async fn archive_worker<T: Send + 'static>(
    lease: Option<Arc<OwnedSemaphorePermit>>,
    operation: impl FnOnce() -> T + Send + 'static,
) -> std::result::Result<T, tokio::task::JoinError> {
    tokio::task::spawn_blocking(move || {
        // Keep the actual broker slot until bounded blocking work finishes,
        // including when its HTTP transaction future is canceled.
        let _lease = lease;
        operation()
    })
    .await
}

async fn scan_open_file(
    c: &UtmConfig,
    p: &UtmPaths,
    file: &mut File,
    context: &ObjectContext,
    lease: Option<Arc<OwnedSemaphorePermit>>,
) -> Result<ScanResult> {
    utm::validate(c)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("scan source must be a regular file");
    }
    let size = metadata.len();
    if size > c.antivirus.max_object_bytes {
        return Ok(blocked_result(
            c,
            String::new(),
            size,
            Verdict::LimitExceeded,
            "object exceeds inspection limit",
        ));
    }
    if !context.complete || context.http_status == 206 || context.content_range {
        return Ok(blocked_result(
            c,
            String::new(),
            size,
            Verdict::Unscannable,
            "partial objects cannot obtain a full-object clean verdict",
        ));
    }
    if context.declared_length.is_some_and(|n| n != size) {
        return Ok(blocked_result(
            c,
            String::new(),
            size,
            Verdict::Unscannable,
            "declared response length does not match complete body",
        ));
    }
    if !matches!(context.content_encoding.as_str(), "identity" | "gzip" | "") {
        return Ok(blocked_result(
            c,
            String::new(),
            size,
            Verdict::Unscannable,
            "unsupported HTTP content encoding",
        ));
    }
    file.seek(SeekFrom::Start(0))?;
    let mut hash = Sha256::new();
    let mut counted = 0u64;
    let mut first = [0u8; 2];
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        if counted == 0 && n >= 2 {
            first.copy_from_slice(&buffer[..2]);
        }
        counted += n as u64;
        if counted > c.antivirus.max_object_bytes {
            bail!("object grew while being scanned");
        }
        hash.update(&buffer[..n]);
    }
    let sha = hex::encode(hash.finalize());
    if counted != size {
        return Ok(blocked_result(
            c,
            sha,
            counted,
            Verdict::Unscannable,
            "object changed during inspection",
        ));
    }
    if context.content_encoding == "gzip" && size > 0 && first != [0x1f, 0x8b] {
        return Ok(blocked_result(
            c,
            sha,
            size,
            Verdict::Unscannable,
            "invalid gzip representation",
        ));
    }
    if !c.antivirus.enabled {
        return Ok(blocked_result(
            c,
            sha,
            size,
            Verdict::ScannerUnavailable,
            "mandatory scanning is disabled",
        ));
    }
    let archive_file = file.try_clone()?;
    let archive_config = c.antivirus.clone();
    let archive_paths = p.clone();
    let inspection = match archive_worker(lease, move || {
        archive_inspect::check(&archive_config, &archive_paths, archive_file)
    })
    .await
    {
        Ok(Ok(inspection)) => inspection,
        Ok(Err(failure)) => {
            return Ok(blocked_result(
                c,
                sha,
                size,
                failure.verdict,
                failure.reason,
            ))
        }
        Err(_) => {
            return Ok(blocked_result(
                c,
                sha,
                size,
                Verdict::ScannerUnavailable,
                "independent archive inspection failed",
            ))
        }
    };
    let identity = match engine_identity(p, c).await {
        Ok(v) => v,
        Err(_) => {
            return Ok(blocked_result(
                c,
                sha,
                size,
                Verdict::ScannerUnavailable,
                "scanner or fresh signatures are unavailable",
            ))
        }
    };
    let policy = UtmPaths::policy_digest(c)?;
    let key = verdict_cache_key(&sha, &identity, &policy)?;
    // VERSION identifies ClamAV's main reported generation, but does not prove
    // the full set of loaded bytecode or local signature files. A Redis hit is
    // useful reputation metadata, never authority to skip a mandatory scan.
    let metadata_cache_hit = cached_verdict(p, &key, c, &identity, &sha, size, &policy)
        .await
        .is_some();
    let scanned = timeout(
        Duration::from_secs(u64::from(c.antivirus.scan_timeout_seconds)),
        async {
            let mut original = native_scan_stream(p, file, size, &sha).await?;
            if original.0 != Verdict::Clean {
                return Ok::<_, anyhow::Error>(original);
            }
            // Each independently expanded member is also scanned as its own
            // complete stream. Native archive heuristics cannot silently skip
            // a leaf and authorize delivery of the enclosing object.
            for member in &inspection.members {
                let mut expanded = member.open()?;
                let result =
                    native_scan_stream(p, &mut expanded, member.bytes, &member.sha256).await?;
                if result.0 != Verdict::Clean {
                    return Ok(result);
                }
            }
            if !inspection.members.is_empty() {
                original.2 = format!(
                    "complete object and {} independently expanded archive members scanned",
                    inspection.members.len()
                );
            }
            Ok(original)
        },
    )
    .await;
    let (verdict, signature, reason) = match scanned {
        Ok(Ok(v)) => v,
        _ => (
            Verdict::ScannerUnavailable,
            None,
            "scanner failed or exceeded inspection deadline".into(),
        ),
    };
    let mut result = ScanResult {
        verdict,
        object_sha256: sha,
        bytes: size,
        reason,
        signature,
        engine_identity: Some(identity.identity_digest.clone()),
        policy_digest: policy,
        scanned_at: crate::runtime::now(),
        cache_hit: metadata_cache_hit,
    };
    // A database reload during a scan invalidates the identity used for the
    // result. Retry occurs on the next request, never cache an ambiguous clean.
    if result.allowed() {
        if engine_identity(p, c)
            .await
            .is_ok_and(|after| after.identity_digest == identity.identity_digest)
        {
            cache_clean(p, &key, c, &result).await;
        } else {
            result.verdict = Verdict::ScannerUnavailable;
            result.reason = "signature generation changed during inspection".into();
        }
    }
    Ok(result)
}

async fn native_scan_stream(
    paths: &UtmPaths,
    file: &mut File,
    expected_bytes: u64,
    expected_sha256: &str,
) -> Result<(Verdict, Option<String>, String)> {
    file.seek(SeekFrom::Start(0))?;
    let mut socket = connect_owned_unix(&paths.clamd_socket(), utm::SCANNER_UID).await?;
    socket.write_all(b"zINSTREAM\0").await?;
    let mut hash = Sha256::new();
    let mut sent = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        sent = sent
            .checked_add(count as u64)
            .context("object length overflow")?;
        if sent > expected_bytes {
            bail!("object changed during scan");
        }
        hash.update(&buffer[..count]);
        socket.write_all(&(count as u32).to_be_bytes()).await?;
        socket.write_all(&buffer[..count]).await?;
    }
    if sent != expected_bytes || hex::encode(hash.finalize()) != expected_sha256 {
        bail!("object identity changed during scan");
    }
    socket.write_all(&0u32.to_be_bytes()).await?;
    let reply = nul_reply(&mut socket, MAX_CLAMD_REPLY).await?;
    parse_clamd_verdict(std::str::from_utf8(&reply)?)
}
pub async fn scan_file(
    c: &UtmConfig,
    p: &UtmPaths,
    path: &Path,
    context: &ObjectContext,
) -> Result<ScanResult> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let mut file = options.open(path)?;
    scan_open_file(c, p, &mut file, context, None).await
}

struct HeldObject {
    file: File,
    path: PathBuf,
    size: u64,
}
impl HeldObject {
    fn create(p: &UtmPaths) -> Result<Self> {
        let path = p
            .spool()
            .join(format!("object-{:032x}", rand::random::<u128>()));
        let mut options = OpenOptions::new();
        options.create_new(true).read(true).write(true);
        #[cfg(unix)]
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        Ok(Self {
            file: options.open(&path)?,
            path,
            size: 0,
        })
    }
    fn append(&mut self, bytes: &[u8], max: u64) -> Result<()> {
        let next = self
            .size
            .checked_add(bytes.len() as u64)
            .context("object size overflow")?;
        if next > max {
            bail!("object exceeds maximum scan size");
        }
        self.file.write_all(bytes)?;
        self.size = next;
        Ok(())
    }
}
impl Drop for HeldObject {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn remove_abandoned_objects(p: &UtmPaths) -> Result<()> {
    // The caller has bound the unique broker listener before this runs, so no
    // other managed broker can still be writing these private spool files.
    for (count, entry) in fs::read_dir(p.spool())?.enumerate() {
        if count >= 4096 {
            bail!("ICAP spool contains too many abandoned objects");
        }
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().context("invalid ICAP spool entry")?;
        if matches!(name, "scan-events.jsonl" | "scan-events.previous.jsonl") {
            let metadata = fs::symlink_metadata(entry.path())?;
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                bail!("ICAP evidence is not a regular file");
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if metadata.uid() != utm::BROKER_UID {
                    bail!("ICAP evidence file has an unexpected owner");
                }
            }
            continue;
        }
        let suffix = name
            .strip_prefix("object-")
            .context("unexpected ICAP spool entry")?;
        if suffix.len() != 32 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("unexpected ICAP spool entry");
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            bail!("ICAP spool contains an unexpected object type");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid() != utm::BROKER_UID {
                bail!("ICAP spool contains an unowned file");
            }
        }
        fs::remove_file(entry.path())?;
    }
    Ok(())
}

#[derive(Debug)]
struct Headers {
    first: String,
    values: BTreeMap<String, String>,
}
fn parse_headers(bytes: &[u8]) -> Result<Headers> {
    if bytes.len() > MAX_HEADER || !bytes.ends_with(b"\r\n\r\n") {
        bail!("invalid bounded protocol header");
    }
    let text = std::str::from_utf8(bytes)?;
    let mut lines = text[..text.len() - 4].split("\r\n");
    let first = lines.next().context("missing start line")?.to_owned();
    if first.is_empty() || first.len() > MAX_LINE {
        bail!("invalid start line");
    }
    let mut values = BTreeMap::new();
    for line in lines {
        if line.len() > MAX_LINE || line.starts_with([' ', '\t']) {
            bail!("folded or oversized headers are not accepted");
        }
        let (k, v) = line.split_once(':').context("invalid header field")?;
        if k.is_empty()
            || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || v.bytes().any(|b| b < 32 && b != b'\t' || b == 127)
        {
            bail!("invalid header field characters");
        }
        let k = k.to_ascii_lowercase();
        let v = v.trim().to_owned();
        if values.contains_key(&k)
            && matches!(
                k.as_str(),
                "encapsulated"
                    | "content-length"
                    | "transfer-encoding"
                    | "content-encoding"
                    | "preview"
                    | "x-client-ip"
                    | "x-aegis-origin-ip"
                    | "x-aegis-auth"
            )
        {
            bail!("ambiguous duplicate protocol header");
        }
        values
            .entry(k)
            .and_modify(|old: &mut String| {
                old.push_str(", ");
                old.push_str(&v);
            })
            .or_insert(v);
    }
    Ok(Headers { first, values })
}
async fn read_header<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut header = Vec::new();
    loop {
        let remaining = MAX_HEADER
            .checked_sub(header.len())
            .context("headers exceed limit")?;
        if remaining == 0 {
            bail!("headers exceed limit");
        }
        // fill_buf avoids an unbounded read_until allocation on a malicious
        // stream which never sends a newline.
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            bail!("unexpected EOF in headers");
        }
        let take = buf
            .iter()
            .position(|b| *b == b'\n')
            .map_or(buf.len(), |i| i + 1)
            .min(remaining);
        header.extend_from_slice(&buf[..take]);
        reader.consume(take);
        if header.ends_with(b"\r\n\r\n") {
            return Ok(header);
        }
    }
}
async fn bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let b = reader.read_u8().await?;
        if line.len() >= limit {
            bail!("protocol line exceeds bound");
        }
        line.push(b);
        if line.ends_with(b"\r\n") {
            line.truncate(line.len() - 2);
            return Ok(line);
        }
    }
}
async fn read_chunks<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    object: &mut HeldObject,
    max: u64,
) -> Result<()> {
    loop {
        let line = bounded_line(reader, 128).await?;
        let text = std::str::from_utf8(&line)?;
        // No preview is advertised or configured. An ieof extension is harmless
        // only on the terminal chunk; all other extensions are refused.
        let size_text = if let Some((n, ext)) = text.split_once(';') {
            if ext.trim() != "ieof" || n != "0" {
                bail!("unsupported ICAP chunk extension");
            }
            n
        } else {
            text
        };
        if size_text.is_empty()
            || size_text.len() > 16
            || !size_text.bytes().all(|b| b.is_ascii_hexdigit())
        {
            bail!("invalid ICAP chunk length");
        }
        let size = u64::from_str_radix(size_text, 16)?;
        if size == 0 {
            let end = bounded_line(reader, 2).await?;
            if !end.is_empty() {
                bail!("ICAP trailers are not accepted");
            }
            return Ok(());
        }
        if size > max.saturating_sub(object.size) {
            bail!("object exceeds maximum scan size");
        }
        let mut left = size;
        let mut buffer = [0u8; 64 * 1024];
        while left > 0 {
            let n = usize::try_from(left.min(buffer.len() as u64))?;
            reader.read_exact(&mut buffer[..n]).await?;
            object.append(&buffer[..n], max)?;
            left -= n as u64;
        }
        let mut end = [0u8; 2];
        reader.read_exact(&mut end).await?;
        if end != *b"\r\n" {
            bail!("invalid ICAP chunk delimiter");
        }
    }
}
fn response_context(headers: &Headers) -> Result<ObjectContext> {
    let tokens = headers.first.split_ascii_whitespace().collect::<Vec<_>>();
    if tokens.len() < 2 || !matches!(tokens[0], "HTTP/1.0" | "HTTP/1.1") {
        bail!("unsupported encapsulated HTTP response");
    }
    let status = tokens[1].parse::<u16>()?;
    if !(100..=599).contains(&status) {
        bail!("invalid HTTP response status");
    }
    if headers.values.contains_key("content-length")
        && headers.values.contains_key("transfer-encoding")
    {
        bail!("ambiguous HTTP framing");
    }
    if headers
        .values
        .get("transfer-encoding")
        .is_some_and(|v| !v.eq_ignore_ascii_case("chunked"))
    {
        bail!("unsupported HTTP transfer encoding");
    }
    let declared_length = headers
        .values
        .get("content-length")
        .map(|n| {
            if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
                bail!("invalid Content-Length");
            }
            Ok(n.parse::<u64>()?)
        })
        .transpose()?;
    Ok(ObjectContext {
        complete: true,
        http_status: status,
        content_encoding: headers
            .values
            .get("content-encoding")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| "identity".into()),
        content_range: headers.values.contains_key("content-range"),
        declared_length,
    })
}
fn encapsulation(value: &str) -> Result<(usize, usize, bool)> {
    let mut entries = Vec::new();
    for token in value.split(',') {
        let (k, v) = token
            .trim()
            .split_once('=')
            .context("invalid ICAP encapsulation")?;
        if !matches!(k, "req-hdr" | "res-hdr" | "res-body" | "null-body") {
            bail!("unsupported ICAP encapsulation field");
        }
        if entries.iter().any(|(old, _)| *old == k) {
            bail!("duplicate ICAP encapsulation field");
        }
        let n = v.parse::<usize>()?;
        if n > MAX_HEADER {
            bail!("encapsulated header exceeds limit");
        }
        entries.push((k, n));
    }
    if entries.len() < 2
        || entries.len() > 3
        || entries[0].1 != 0
        || entries.windows(2).any(|w| w[1].1 < w[0].1)
    {
        bail!("invalid ICAP offset ordering");
    }
    let res = entries
        .iter()
        .find(|(k, _)| *k == "res-hdr")
        .context("response headers required")?
        .1;
    let (last, body) = *entries.last().unwrap();
    if !matches!(last, "res-body" | "null-body") || body <= res {
        bail!("response body must follow headers");
    }
    if entries.len() == 3 && entries[0].0 != "req-hdr"
        || entries.len() == 2 && entries[0].0 != "res-hdr"
    {
        bail!("unexpected ICAP encapsulation order");
    }
    Ok((res, body, last == "null-body"))
}
async fn blocked_http<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    reason: &str,
) -> Result<()> {
    // Reason is an internal fixed string, never response/reflected URL content.
    let body=format!("AEGIS blocked this response because complete content inspection did not permit delivery.\nReason: {reason}\n");
    let http=format!("HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len());
    writer.write_all(format!("ICAP/1.0 200 OK\r\nISTag: \"aegis-strict-v1\"\r\nConnection: close\r\nEncapsulated: res-hdr=0, res-body={}\r\n\r\n",http.len()).as_bytes()).await?;
    writer.write_all(http.as_bytes()).await?;
    writer
        .write_all(format!("{:x}\r\n", body.len()).as_bytes())
        .await?;
    writer.write_all(body.as_bytes()).await?;
    writer.write_all(b"\r\n0\r\n\r\n").await?;
    writer.flush().await?;
    Ok(())
}
async fn deliver<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    http: &[u8],
    object: &mut HeldObject,
) -> Result<()> {
    object.file.seek(SeekFrom::Start(0))?;
    writer.write_all(format!("ICAP/1.0 200 OK\r\nISTag: \"aegis-strict-v1\"\r\nConnection: close\r\nEncapsulated: res-hdr=0, res-body={}\r\n\r\n",http.len()).as_bytes()).await?;
    writer.write_all(http).await?;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let n = object.file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        writer.write_all(format!("{n:x}\r\n").as_bytes()).await?;
        writer.write_all(&buffer[..n]).await?;
        writer.write_all(b"\r\n").await?;
    }
    writer.write_all(b"0\r\n\r\n").await?;
    writer.flush().await?;
    Ok(())
}
fn append_event(
    p: &UtmPaths,
    result: &ScanResult,
    source: Option<IpAddr>,
    destination: Option<IpAddr>,
) -> Result<()> {
    let _guard = EVENT_LOCK
        .lock()
        .map_err(|_| anyhow::anyhow!("scan event lock is poisoned"))?;
    let path = p.spool().join("scan-events.jsonl");
    if let Ok(metadata) = fs::symlink_metadata(&path) {
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            bail!("scan event path is not a regular file");
        }
        if metadata.len() > EVENT_LIMIT {
            fs::rename(&path, p.spool().join("scan-events.previous.jsonl"))?;
        }
    }
    let mut data = serde_json::to_vec(
        &json!({"event_type":"aegis_content_scan","timestamp":result.scanned_at,"src_ip":source.map(|i|i.to_string()),"dst_ip":destination.map(|i|i.to_string()),"verdict":result,"evidence_scope":"authenticated_proxied_response_object","malicious_bytes_released":false}),
    )?;
    data.push(b'\n');
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = options.open(path)?;
    file.write_all(&data)?;
    file.sync_data()?;
    Ok(())
}
pub fn evidence_tail(p: &UtmPaths, limit: usize) -> Result<Vec<Value>> {
    if limit > 256 {
        bail!("scan evidence limit is 256");
    }
    let data = utm::read_regular(
        &p.spool().join("scan-events.jsonl"),
        EVENT_LIMIT + 16 * 1024,
    )?;
    data.split(|b| *b == b'\n')
        .filter(|b| !b.is_empty())
        .rev()
        .take(limit)
        .map(|line| Ok(serde_json::from_slice(line)?))
        .collect()
}

async fn handle_connection(
    stream: TcpStream,
    c: Arc<UtmConfig>,
    p: Arc<UtmPaths>,
    secret: Arc<Vec<u8>>,
    lease: Option<Arc<OwnedSemaphorePermit>>,
) -> Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::with_capacity(8192, reader);
    let first = read_header(&mut reader).await?;
    let headers = parse_headers(&first)?;
    let pieces = headers.first.split_ascii_whitespace().collect::<Vec<_>>();
    if pieces.len() != 3
        || pieces[2] != "ICAP/1.0"
        || !matches!(
            pieces[1],
            "icap://127.0.0.1:11344/scan" | "icap://localhost:11344/scan"
        )
    {
        bail!("unknown ICAP service");
    }
    if pieces[0] == "OPTIONS" {
        writer.write_all(b"ICAP/1.0 200 OK\r\nMethods: RESPMOD\r\nService: AEGIS complete-object antivirus\r\nISTag: \"aegis-strict-v1\"\r\nOptions-TTL: 60\r\nTransfer-Complete: *\r\nConnection: close\r\nEncapsulated: null-body=0\r\n\r\n").await?;
        return Ok(());
    }
    if pieces[0] != "RESPMOD" || headers.values.contains_key("preview") {
        bail!("ICAP requires complete RESPMOD without preview");
    }
    let credential = headers
        .values
        .get("x-aegis-auth")
        .context("ICAP transaction is not authenticated")?
        .as_bytes();
    if credential.len() != secret.len()
        || credential
            .iter()
            .zip(secret.iter())
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            != 0
    {
        bail!("ICAP transaction authentication failed");
    }
    let source = Some(
        headers
            .values
            .get("x-client-ip")
            .context("ICAP client identity is missing")?
            .parse::<IpAddr>()
            .context("ICAP client identity is not a numeric IP")?,
    );
    let destination = match headers.values.get("x-aegis-origin-ip") {
        None => None,
        Some(value) if value == "-" => None,
        Some(value) => Some(
            value
                .parse::<IpAddr>()
                .context("ICAP origin identity is not a numeric IP")?,
        ),
    };
    for address in [source, destination].into_iter().flatten() {
        if address.is_unspecified()
            || address.is_multicast()
            || matches!(address, IpAddr::V4(ip) if ip.is_broadcast())
        {
            bail!("ICAP peer metadata is not unicast");
        }
    }
    if let Some(ip) = source {
        if !c
            .proxy
            .allowed_networks
            .iter()
            .any(|n| n.parse::<ipnet::IpNet>().is_ok_and(|n| n.contains(&ip)))
        {
            bail!("ICAP source is outside configured proxy clients");
        }
    }
    let (res_offset, body_offset, null_body) = encapsulation(
        headers
            .values
            .get("encapsulated")
            .context("missing ICAP encapsulation")?,
    )?;
    let mut encapsulated = vec![0u8; body_offset];
    reader.read_exact(&mut encapsulated).await?;
    if res_offset > 0 {
        let request = parse_headers(&encapsulated[..res_offset])?;
        if !request.first.ends_with(" HTTP/1.1") && !request.first.ends_with(" HTTP/1.0") {
            bail!("invalid encapsulated request");
        }
    }
    let http = &encapsulated[res_offset..];
    let response = parse_headers(http)?;
    let context = response_context(&response)?;
    let mut object = HeldObject::create(&p)?;
    if !null_body {
        if read_chunks(&mut reader, &mut object, c.antivirus.max_object_bytes)
            .await
            .is_err()
        {
            let result = blocked_result(
                &c,
                String::new(),
                object.size,
                Verdict::Unscannable,
                "invalid, truncated or oversized response body",
            );
            let _ = append_event(&p, &result, source, destination);
            return blocked_http(&mut writer, &result.reason).await;
        }
    }
    object.file.sync_data()?;
    // HEAD/204/304 have no representation body to scan. They must not be used
    // to release a body; cache is disabled for this mandatory scan route.
    let no_body_status = matches!(context.http_status, 204 | 304);
    let request_is_head = res_offset > 0 && encapsulated[..res_offset].starts_with(b"HEAD ");
    let mut result = if null_body && (no_body_status || request_is_head) && object.size == 0 {
        ScanResult {
            verdict: Verdict::Clean,
            object_sha256: storage::digest(b""),
            bytes: 0,
            reason: "HTTP metadata response has no content body".into(),
            signature: None,
            engine_identity: None,
            policy_digest: UtmPaths::policy_digest(&c)?,
            scanned_at: crate::runtime::now(),
            cache_hit: false,
        }
    } else {
        match scan_open_file(&c, &p, &mut object.file, &context, lease).await {
            Ok(result) => result,
            Err(_) => blocked_result(
                &c,
                String::new(),
                object.size,
                Verdict::ScannerUnavailable,
                "inspection could not complete",
            ),
        }
    };
    if result.allowed() {
        match utm::content_containment(&p, source, destination, crate::runtime::now()) {
            Ok(Some(reason)) => {
                result.verdict = Verdict::PolicyBlocked;
                result.reason = reason.into();
            }
            Ok(None) => {}
            Err(_) => {
                result.verdict = Verdict::Unscannable;
                result.reason =
                    "current content-containment identity or policy is unavailable".into();
            }
        }
    }
    append_event(&p, &result, source, destination)?;
    if result.allowed() {
        deliver(&mut writer, http, &mut object).await
    } else {
        blocked_http(&mut writer, &result.reason).await
    }
}

/// Run the local ICAP broker as the dedicated unprivileged account. Runtime
/// starts it only after clamd is available and before exposing the proxy.
pub async fn serve_icap(c: UtmConfig, p: UtmPaths) -> Result<()> {
    utm::validate(&c)?;
    if !c.enabled || !c.antivirus.enabled {
        bail!("ICAP broker requires enabled mandatory antivirus");
    }
    #[cfg(unix)]
    if unsafe { libc::geteuid() } != utm::BROKER_UID {
        bail!("ICAP broker must run as its dedicated unprivileged UID");
    }
    let metadata = fs::symlink_metadata(p.spool())?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("ICAP spool is not a real directory");
    }
    // A stale/unavailable engine prevents the mandatory service from advertising
    // readiness. A later failure also produces a blocking per-object verdict.
    engine_identity(&p, &c).await?;
    let secret = Arc::new(utm::icap_authentication_secret(&p)?);
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, utm::ICAP_PORT)).await?;
    remove_abandoned_objects(&p)?;
    let permits = Arc::new(Semaphore::new(usize::from(c.antivirus.concurrent_scans)));
    let c = Arc::new(c);
    let p = Arc::new(p);
    loop {
        let (stream, peer) = listener.accept().await?;
        if !peer.ip().is_loopback() {
            continue;
        }
        let permit = match permits.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                drop(stream);
                continue;
            }
        };
        let c = c.clone();
        let p = p.clone();
        let secret = secret.clone();
        tokio::spawn(async move {
            let permit = Arc::new(permit);
            let duration = Duration::from_secs(u64::from(c.antivirus.transaction_timeout_seconds));
            let _ = timeout(
                duration,
                handle_connection(stream, c, p, secret, Some(permit.clone())),
            )
            .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn canceled_archive_work_retains_its_broker_resource_permit() {
        let permits = Arc::new(Semaphore::new(1));
        let lease = Arc::new(permits.clone().try_acquire_owned().unwrap());
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (finish_tx, finish_rx) = std::sync::mpsc::channel();
        let caller = tokio::spawn(async move {
            archive_worker(Some(lease), move || {
                let _ = started_tx.send(());
                finish_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            })
            .await
        });
        timeout(Duration::from_secs(1), started_rx)
            .await
            .unwrap()
            .unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        assert_eq!(
            permits.available_permits(),
            0,
            "canceled transaction freed an active worker slot"
        );
        finish_tx.send(()).unwrap();
        timeout(Duration::from_secs(1), async {
            while permits.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(permits.available_permits(), 1);
    }
    #[test]
    fn only_exact_clean_is_clean() {
        assert_eq!(parse_clamd_verdict("stream: OK").unwrap().0, Verdict::Clean);
        assert!(parse_clamd_verdict("stream: OK trailing").is_err());
        assert!(parse_clamd_verdict("garbage OK").is_err());
        assert_eq!(
            parse_clamd_verdict("stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND")
                .unwrap()
                .0,
            Verdict::LimitExceeded
        );
        assert_eq!(
            parse_clamd_verdict("stream: Heuristics.Encrypted.Zip FOUND")
                .unwrap()
                .0,
            Verdict::Unscannable
        );
        assert_eq!(
            parse_clamd_verdict("stream: Win.Test FOUND").unwrap().0,
            Verdict::Malware
        );
    }
    #[test]
    fn ambiguous_headers_rejected() {
        assert!(parse_headers(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n"
        )
        .is_err());
        let h = parse_headers(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .unwrap();
        assert!(response_context(&h).is_err());
        assert!(parse_headers(b"RESPMOD icap://127.0.0.1:11344/scan ICAP/1.0\r\nX-Aegis-Auth: a\r\nX-Aegis-Auth: b\r\n\r\n").is_err());
    }

    #[tokio::test]
    async fn unauthenticated_icap_cannot_create_client_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let paths = UtmPaths::new(dir.path());
        utm::prepare_paths(&paths).unwrap();
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server_paths = paths.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_connection(
                stream,
                Arc::new(UtmConfig::default()),
                Arc::new(server_paths),
                Arc::new(vec![b'a'; 64]),
                None,
            )
            .await
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(b"RESPMOD icap://127.0.0.1:11344/scan ICAP/1.0\r\nX-Client-IP: 127.0.0.1\r\nEncapsulated: null-body=0\r\n\r\n").await.unwrap();
        let mut reply = Vec::new();
        timeout(Duration::from_secs(2), client.read_to_end(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert!(reply.is_empty());
        assert!(server.await.unwrap().is_err());
        assert!(!paths.spool().join("scan-events.jsonl").exists());
    }
    #[test]
    fn offsets_are_closed() {
        assert_eq!(
            encapsulation("req-hdr=0, res-hdr=100, res-body=200").unwrap(),
            (100, 200, false)
        );
        assert!(encapsulation("res-hdr=0, res-hdr=10, res-body=20").is_err());
        assert!(encapsulation("res-body=0, res-hdr=10").is_err());
        assert!(encapsulation("res-hdr=1, res-body=20").is_err());
    }

    #[tokio::test]
    async fn icap_holds_every_original_byte_until_a_complete_verdict() {
        let dir = tempfile::tempdir().unwrap();
        let paths = UtmPaths::new(dir.path());
        utm::prepare_paths(&paths).unwrap();
        let mut config = UtmConfig::default();
        config.enabled = true;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let config = Arc::new(config);
        let paths = Arc::new(paths);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_connection(stream, config, paths, Arc::new(vec![b'a'; 64]), None).await
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        let http=b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nContent-Type: application/octet-stream\r\n\r\n";
        let request=format!("RESPMOD icap://127.0.0.1:11344/scan ICAP/1.0\r\nX-Client-IP: 127.0.0.1\r\nX-Aegis-Auth: {}\r\nEncapsulated: res-hdr=0, res-body={}\r\n\r\n","a".repeat(64),http.len());
        client.write_all(request.as_bytes()).await.unwrap();
        client.write_all(http).await.unwrap();
        client
            .write_all(b"11\r\nORIGINAL-PAYLOAD!\r\n")
            .await
            .unwrap();
        let mut byte = [0u8; 1];
        assert!(
            timeout(Duration::from_millis(75), client.read(&mut byte))
                .await
                .is_err(),
            "original bytes escaped before complete body"
        );
        client.write_all(b"0\r\n\r\n").await.unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(5), client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&response).contains("403 Forbidden"));
        assert!(!response
            .windows(b"ORIGINAL-PAYLOAD!".len())
            .any(|w| w == b"ORIGINAL-PAYLOAD!"));
        assert!(server.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn oversized_chunk_is_rejected_before_allocation() {
        let dir = tempfile::tempdir().unwrap();
        let paths = UtmPaths::new(dir.path());
        utm::prepare_paths(&paths).unwrap();
        let mut object = HeldObject::create(&paths).unwrap();
        let mut input = BufReader::new(&b"ffffffffffffffff\r\n"[..]);
        assert!(read_chunks(&mut input, &mut object, 1024).await.is_err());
        assert_eq!(object.size, 0);
    }
}
