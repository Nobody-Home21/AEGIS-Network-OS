//! Local administrator authentication shared with the appliance console.
//! Passwords are sent only on stdin to a fixed OpenSSL SHA-512-crypt command.
//! The web application keeps bounded, expiring sessions in memory only.
use crate::{runtime, storage};
use anyhow::{bail, Context, Result};
use fs2::FileExt;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, VecDeque},
    fs::{self, File},
    io::{Read, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const HASH_FILE: &str = "console-password.hash";
const DEFAULT_MARKER: &str = "admin-default-password";
const SESSION_SECONDS: u64 = 3600;
const IDLE_SECONDS: u64 = 900;
const MAX_SESSIONS: usize = 64;
const MAX_PEERS: usize = 256;
// Single-vCPU appliance execution can be slower than host execution. Keep the
// cryptographic cost fixed and bound only how long one helper may run.
const PASSWORD_HASH_BUDGET: Duration = Duration::from_secs(15);
const CONSOLE_TRANSACTION_BUDGET: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HelperFailure {
    Start,
    Input,
    Wait,
    Deadline,
    Output,
    OutputLimit,
    Exit,
}
impl HelperFailure {
    fn code(self) -> &'static str {
        match self {
            Self::Start => "helper_start",
            Self::Input => "helper_input",
            Self::Wait => "helper_wait",
            Self::Deadline => "helper_deadline",
            Self::Output => "helper_output",
            Self::OutputLimit => "helper_output_limit",
            Self::Exit => "helper_exit",
        }
    }
}
impl std::fmt::Display for HelperFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for HelperFailure {}

#[derive(Clone, Copy)]
enum UnavailableStage {
    LoginRateLimit,
    LoginCredential,
    LoginSalt,
    LoginHash,
    LoginSession,
    LoginWorker,
    ChangeCredential,
    ChangeSalt,
    ChangeCurrentHash,
    ChangeNewHash,
    ChangeConsole,
    ChangeStore,
    ChangeMarker,
    ChangeSessions,
    ChangeWorker,
}
impl UnavailableStage {
    fn code(self) -> &'static str {
        match self {
            Self::LoginRateLimit => "login_rate_limit",
            Self::LoginCredential => "login_credential",
            Self::LoginSalt => "login_salt",
            Self::LoginHash => "login_hash",
            Self::LoginSession => "login_session",
            Self::LoginWorker => "login_worker",
            Self::ChangeCredential => "change_credential",
            Self::ChangeSalt => "change_salt",
            Self::ChangeCurrentHash => "change_current_hash",
            Self::ChangeNewHash => "change_new_hash",
            Self::ChangeConsole => "change_console",
            Self::ChangeStore => "change_store",
            Self::ChangeMarker => "change_marker",
            Self::ChangeSessions => "change_sessions",
            Self::ChangeWorker => "change_worker",
        }
    }
    fn fallback_reason(self) -> &'static str {
        match self {
            Self::LoginCredential | Self::ChangeCredential => "credential_state",
            Self::LoginSalt | Self::ChangeSalt => "hash_format",
            Self::LoginHash | Self::ChangeCurrentHash | Self::ChangeNewHash => "hash_output",
            Self::LoginRateLimit | Self::LoginSession | Self::ChangeSessions => "session_state",
            Self::LoginWorker | Self::ChangeWorker => "worker_join",
            Self::ChangeConsole | Self::ChangeStore => "credential_write",
            Self::ChangeMarker => "marker_remove",
        }
    }
}

fn unavailable_diagnostic(stage: UnavailableStage, error: Option<&anyhow::Error>) -> String {
    let reason = error
        .and_then(|error| error.downcast_ref::<HelperFailure>())
        .map(|failure| failure.code())
        .unwrap_or_else(|| stage.fallback_reason());
    // This grammar contains only fixed codes. Never format the underlying
    // error, helper command/arguments, input/output, salt, hash or session.
    format!(
        "AEGIS_AUTH_UNAVAILABLE stage={} reason={reason}",
        stage.code()
    )
}
fn unavailable(stage: UnavailableStage, error: Option<&anyhow::Error>) -> AuthError {
    let _ = writeln!(
        std::io::stderr().lock(),
        "{}",
        unavailable_diagnostic(stage, error)
    );
    AuthError::Unavailable
}

#[derive(Clone)]
pub struct AuthService {
    directory: PathBuf,
    sync_console: bool,
    inner: Arc<Mutex<AuthInner>>,
    gate: Arc<tokio::sync::Semaphore>,
}
#[derive(Default)]
struct AuthInner {
    sessions: BTreeMap<[u8; 32], Session>,
    attempts: BTreeMap<IpAddr, VecDeque<Instant>>,
    global_attempts: VecDeque<Instant>,
}
struct Session {
    created: Instant,
    last_used: Instant,
    credential: [u8; 32],
}
#[derive(Debug, Clone, Copy)]
pub enum AuthError {
    Invalid,
    RateLimited,
    Busy,
    InvalidPassword,
    Unavailable,
    Conflict,
}
impl AuthError {
    pub fn message(self) -> &'static str {
        match self {
            Self::Invalid => "Invalid administrator credentials",
            Self::RateLimited => "Too many sign-in attempts; try again in one minute",
            Self::Busy => "Another credential operation is running; try again shortly",
            Self::InvalidPassword => {
                "New password must contain 12–128 UTF-8 bytes without control characters"
            }
            Self::Unavailable => "Administrator authentication is temporarily unavailable",
            Self::Conflict => "Credentials changed during this request; sign in again",
        }
    }
}
#[derive(Serialize)]
pub struct LoginResult {
    pub token: String,
    pub username: &'static str,
    pub expires_at: u64,
    pub idle_timeout_seconds: u64,
    pub default_password: bool,
}
#[derive(Serialize)]
pub struct AuthStatus {
    pub username: &'static str,
    pub default_password: bool,
    pub shared_console_password: bool,
    pub session_lifetime_seconds: u64,
    pub idle_timeout_seconds: u64,
}

fn constant_equal(left: &[u8], right: &[u8]) -> bool {
    let mut diff = left.len() ^ right.len();
    for (a, b) in left.iter().zip(right) {
        diff |= usize::from(*a ^ *b);
    }
    diff == 0
}
fn digest(value: &[u8]) -> [u8; 32] {
    Sha256::digest(value).into()
}
fn valid_password(value: &str, minimum: usize) -> bool {
    (minimum..=128).contains(&value.len()) && !value.chars().any(char::is_control)
}
fn hash_salt(value: &str) -> Result<String> {
    let parts: Vec<&str> = value.split('$').collect();
    if parts.len() != 5 || parts[0] != "" || parts[1] != "6" || parts[2] != "rounds=100000" {
        bail!("invalid password hash format");
    }
    let alphabet = |part: &str| {
        part.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'/')
    };
    if parts[3].is_empty()
        || parts[3].len() > 16
        || parts[4].len() != 86
        || !alphabet(parts[3])
        || !alphabet(parts[4])
    {
        bail!("invalid password hash components");
    }
    Ok(format!("rounds=100000${}", parts[3]))
}

fn stop_helper(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}
fn run_bounded(
    program: &str,
    args: &[&str],
    input: &[u8],
    budget: Duration,
) -> std::result::Result<Vec<u8>, HelperFailure> {
    let deadline = Instant::now() + budget;
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| HelperFailure::Start)?;
    if !child
        .stdin
        .take()
        .is_some_and(|mut stdin| stdin.write_all(input).is_ok())
    {
        stop_helper(&mut child);
        return Err(HelperFailure::Input);
    }
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => {
                // An externally reaped child is no longer ours to signal.
                // Its numeric PID could already identify another process.
                #[cfg(unix)]
                if error.raw_os_error() == Some(libc::ECHILD) {
                    return Err(HelperFailure::Wait);
                }
                stop_helper(&mut child);
                return Err(HelperFailure::Wait);
            }
        }
        if Instant::now() >= deadline {
            stop_helper(&mut child);
            return Err(HelperFailure::Deadline);
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    if !status.success() {
        return Err(HelperFailure::Exit);
    }
    let mut output = Vec::new();
    child
        .stdout
        .take()
        .ok_or(HelperFailure::Output)?
        .take(513)
        .read_to_end(&mut output)
        .map_err(|_| HelperFailure::Output)?;
    if output.len() > 512 {
        return Err(HelperFailure::OutputLimit);
    }
    Ok(output)
}
fn hash_password(password: &str, salt: &str) -> Result<String> {
    let input = format!("{password}\n");
    let result = run_bounded(
        "/usr/bin/openssl",
        &["passwd", "-6", "-salt", salt, "-stdin"],
        input.as_bytes(),
        PASSWORD_HASH_BUDGET,
    )?;
    let hash = String::from_utf8(result)?.trim().to_owned();
    hash_salt(&hash)?;
    Ok(hash)
}
fn lock_credentials(directory: &Path) -> Result<File> {
    storage::private_dir(directory)?;
    let path = directory.join("console-password.lock");
    if fs::symlink_metadata(&path).is_ok_and(|m| !m.is_file()) {
        bail!("credential lock must be a regular private file");
    }
    let file = storage::private_file(&path, false)?;
    file.try_lock_exclusive()
        .context("another credential operation is active")?;
    Ok(file)
}
fn read_hash(directory: &Path) -> Result<String> {
    let path = directory.join(HASH_FILE);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(&path)?.permissions().mode() & 0o077 != 0 {
            bail!("password hash permissions are not private");
        }
    }
    let hash = String::from_utf8(storage::read_bounded(&path, 256)?)?
        .trim()
        .to_owned();
    hash_salt(&hash)?;
    Ok(hash)
}
fn ensure_hash(directory: &Path) -> Result<String> {
    if directory.join(HASH_FILE).exists() {
        return read_hash(directory);
    }
    let _lock = lock_credentials(directory)?;
    if directory.join(HASH_FILE).exists() {
        return read_hash(directory);
    }
    let salt = format!("rounds=100000${:016x}", rand::random::<u64>());
    let hash = hash_password("aegis", &salt)?;
    storage::atomic_bytes(&directory.join(DEFAULT_MARKER), b"1\n")?;
    storage::atomic_bytes(&directory.join(HASH_FILE), format!("{hash}\n").as_bytes())?;
    Ok(hash)
}

impl AuthService {
    pub fn new(directory: &Path, live: bool) -> Self {
        Self {
            directory: directory.into(),
            sync_console: live
                && directory.canonicalize().ok().as_deref()
                    == Some(Path::new("/var/lib/aegis/controller")),
            inner: Arc::new(Mutex::new(AuthInner::default())),
            gate: Arc::new(tokio::sync::Semaphore::new(2)),
        }
    }
    pub fn status(&self) -> AuthStatus {
        AuthStatus {
            username: "admin",
            default_password: !self.directory.join(HASH_FILE).exists()
                || self.directory.join(DEFAULT_MARKER).is_file(),
            shared_console_password: self.sync_console,
            session_lifetime_seconds: SESSION_SECONDS,
            idle_timeout_seconds: IDLE_SECONDS,
        }
    }
    fn rate_limit(&self, peer: IpAddr) -> std::result::Result<(), AuthError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| unavailable(UnavailableStage::LoginRateLimit, None))?;
        let now = Instant::now();
        let recent = |t: &Instant| now.saturating_duration_since(*t) < Duration::from_secs(60);
        inner.global_attempts.retain(recent);
        inner.attempts.retain(|_, times| {
            times.retain(recent);
            !times.is_empty()
        });
        if inner.global_attempts.len() >= 60
            || inner.attempts.get(&peer).is_some_and(|v| v.len() >= 12)
        {
            return Err(AuthError::RateLimited);
        }
        if !inner.attempts.contains_key(&peer) && inner.attempts.len() >= MAX_PEERS {
            return Err(AuthError::RateLimited);
        }
        inner.global_attempts.push_back(now);
        inner.attempts.entry(peer).or_default().push_back(now);
        Ok(())
    }
    pub async fn login(
        &self,
        peer: IpAddr,
        username: String,
        password: String,
    ) -> std::result::Result<LoginResult, AuthError> {
        self.rate_limit(peer)?;
        if username.len() > 64 || !valid_password(&password, 1) {
            return Err(AuthError::Invalid);
        }
        let permit = self
            .gate
            .clone()
            .try_acquire_owned()
            .map_err(|_| AuthError::Busy)?;
        let service = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let hash = ensure_hash(&service.directory)
                .map_err(|error| unavailable(UnavailableStage::LoginCredential, Some(&error)))?;
            let salt = hash_salt(&hash)
                .map_err(|error| unavailable(UnavailableStage::LoginSalt, Some(&error)))?;
            let actual = hash_password(&password, &salt)
                .map_err(|error| unavailable(UnavailableStage::LoginHash, Some(&error)))?;
            if username != "admin" || !constant_equal(hash.as_bytes(), actual.as_bytes()) {
                return Err(AuthError::Invalid);
            }
            // Console password rotation can occur while the hash process runs.
            if read_hash(&service.directory).ok().as_deref() != Some(&hash) {
                return Err(AuthError::Conflict);
            }
            let token = hex::encode(rand::random::<[u8; 32]>());
            let mut inner = service
                .inner
                .lock()
                .map_err(|_| unavailable(UnavailableStage::LoginSession, None))?;
            let at = Instant::now();
            inner.sessions.retain(|_, s| {
                at.duration_since(s.created).as_secs() < SESSION_SECONDS
                    && at.duration_since(s.last_used).as_secs() < IDLE_SECONDS
            });
            if inner.sessions.len() >= MAX_SESSIONS {
                if let Some(oldest) = inner
                    .sessions
                    .iter()
                    .min_by_key(|(_, s)| s.created)
                    .map(|(k, _)| *k)
                {
                    inner.sessions.remove(&oldest);
                }
            }
            inner.sessions.insert(
                digest(token.as_bytes()),
                Session {
                    created: at,
                    last_used: at,
                    credential: digest(hash.as_bytes()),
                },
            );
            Ok(LoginResult {
                token,
                username: "admin",
                expires_at: runtime::now() + SESSION_SECONDS,
                idle_timeout_seconds: IDLE_SECONDS,
                default_password: service.status().default_password,
            })
        })
        .await
        .map_err(|_| unavailable(UnavailableStage::LoginWorker, None))?
    }
    pub fn authenticate(&self, token: &str) -> bool {
        if token.len() != 64 {
            return false;
        }
        let Ok(hash) = read_hash(&self.directory) else {
            return false;
        };
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        let key = digest(token.as_bytes());
        let at = Instant::now();
        let valid = inner.sessions.get(&key).is_some_and(|s| {
            at.duration_since(s.created).as_secs() < SESSION_SECONDS
                && at.duration_since(s.last_used).as_secs() < IDLE_SECONDS
                && constant_equal(&s.credential, &digest(hash.as_bytes()))
        });
        if valid {
            if let Some(session) = inner.sessions.get_mut(&key) {
                session.last_used = at;
            }
        } else {
            inner.sessions.remove(&key);
        }
        valid
    }
    pub fn logout(&self, token: &str) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.sessions.remove(&digest(token.as_bytes()));
        }
    }
    pub async fn change_password(
        &self,
        current: String,
        new: String,
    ) -> std::result::Result<(), AuthError> {
        if !valid_password(&current, 1) {
            return Err(AuthError::Invalid);
        }
        if !valid_password(&new, 12) {
            return Err(AuthError::InvalidPassword);
        }
        let permit = self
            .gate
            .clone()
            .try_acquire_owned()
            .map_err(|_| AuthError::Busy)?;
        let service = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let old = ensure_hash(&service.directory)
                .map_err(|error| unavailable(UnavailableStage::ChangeCredential, Some(&error)))?;
            let candidate = hash_password(
                &current,
                &hash_salt(&old)
                    .map_err(|error| unavailable(UnavailableStage::ChangeSalt, Some(&error)))?,
            )
            .map_err(|error| unavailable(UnavailableStage::ChangeCurrentHash, Some(&error)))?;
            if !constant_equal(old.as_bytes(), candidate.as_bytes()) {
                return Err(AuthError::Invalid);
            }
            let new_hash = hash_password(
                &new,
                &format!("rounds=100000${:016x}", rand::random::<u64>()),
            )
            .map_err(|error| unavailable(UnavailableStage::ChangeNewHash, Some(&error)))?;
            if service.sync_console {
                let input = format!("{old}\n{new_hash}\n");
                run_bounded(
                    "/usr/sbin/aegis-console-credentials",
                    &["replace-hash"],
                    input.as_bytes(),
                    CONSOLE_TRANSACTION_BUDGET,
                )
                .map_err(|error| {
                    unavailable(UnavailableStage::ChangeConsole, Some(&error.into()))
                })?;
            } else {
                let _lock = lock_credentials(&service.directory).map_err(|_| AuthError::Busy)?;
                if read_hash(&service.directory).ok().as_deref() != Some(&old) {
                    return Err(AuthError::Conflict);
                }
                storage::atomic_bytes(
                    &service.directory.join(HASH_FILE),
                    format!("{new_hash}\n").as_bytes(),
                )
                .map_err(|error| unavailable(UnavailableStage::ChangeStore, Some(&error)))?;
                if service.directory.join(DEFAULT_MARKER).exists() {
                    fs::remove_file(service.directory.join(DEFAULT_MARKER)).map_err(|error| {
                        unavailable(UnavailableStage::ChangeMarker, Some(&error.into()))
                    })?;
                }
            }
            if read_hash(&service.directory).ok().as_deref() != Some(&new_hash) {
                return Err(AuthError::Conflict);
            }
            service
                .inner
                .lock()
                .map_err(|_| unavailable(UnavailableStage::ChangeSessions, None))?
                .sessions
                .clear();
            Ok(())
        })
        .await
        .map_err(|_| unavailable(UnavailableStage::ChangeWorker, None))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn helper_failures_have_fixed_secret_free_diagnostics() {
        let private = "PRIVATE-password-hash-salt-token-and-helper-arguments";
        for (failure, code) in [
            (HelperFailure::Start, "helper_start"),
            (HelperFailure::Input, "helper_input"),
            (HelperFailure::Wait, "helper_wait"),
            (HelperFailure::Deadline, "helper_deadline"),
            (HelperFailure::Output, "helper_output"),
            (HelperFailure::OutputLimit, "helper_output_limit"),
            (HelperFailure::Exit, "helper_exit"),
        ] {
            let error = anyhow::Error::new(failure).context(private);
            assert_eq!(
                unavailable_diagnostic(UnavailableStage::LoginHash, Some(&error)),
                format!("AEGIS_AUTH_UNAVAILABLE stage=login_hash reason={code}")
            );
        }
        let error = anyhow::anyhow!("{private}");
        assert_eq!(
            unavailable_diagnostic(UnavailableStage::LoginCredential, Some(&error)),
            "AEGIS_AUTH_UNAVAILABLE stage=login_credential reason=credential_state"
        );
        assert_eq!(
            unavailable_diagnostic(UnavailableStage::ChangeNewHash, Some(&error)),
            "AEGIS_AUTH_UNAVAILABLE stage=change_new_hash reason=hash_output"
        );
        // An actual failed child may put private values in its arguments,
        // stdin, stdout and stderr. None becomes part of its typed failure.
        let failure = run_bounded(
            "/bin/sh",
            &[
                "-c",
                "while IFS= read -r line; do :; done; printf '%s' \"$1\"; printf '%s' \"$1\" >&2; exit 7",
                "aegis-auth-test",
                private,
            ],
            private.as_bytes(),
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert_eq!(failure, HelperFailure::Exit);
        assert_eq!(
            unavailable_diagnostic(UnavailableStage::ChangeConsole, Some(&failure.into())),
            "AEGIS_AUTH_UNAVAILABLE stage=change_console reason=helper_exit"
        );
    }

    #[cfg(unix)]
    #[test]
    fn helper_deadline_terminates_and_reaps_child() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("helper.pid");
        let started = Instant::now();
        let failure = run_bounded(
            "/bin/sh",
            &[
                "-c",
                "printf '%s\\n' \"$$\" > \"$1\"; exec /bin/sleep 30",
                "aegis-auth-test",
                pid_file.to_str().unwrap(),
            ],
            b"test-input\n",
            Duration::from_millis(300),
        )
        .unwrap_err();
        assert_eq!(failure, HelperFailure::Deadline);
        assert!(started.elapsed() < Duration::from_secs(5));
        let pid: libc::pid_t = fs::read_to_string(pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let mut status = 0;
        // A timed-out child must be reaped, not left running or as a zombie.
        assert_eq!(
            unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }

    #[test]
    fn helper_output_limit_rejects_truncated_results() {
        let output = "x".repeat(513);
        assert_eq!(
            run_bounded("/bin/echo", &[&output], b"", Duration::from_secs(1)).unwrap_err(),
            HelperFailure::OutputLimit
        );
    }

    #[tokio::test]
    async fn hash_deadline_and_operation_gate_preserve_bounded_work() {
        assert_eq!(PASSWORD_HASH_BUDGET, Duration::from_secs(15));
        assert_eq!(CONSOLE_TRANSACTION_BUDGET, Duration::from_secs(8));
        let dir = tempfile::tempdir().unwrap();
        let auth = AuthService::new(dir.path(), false);
        let first = auth.gate.clone().try_acquire_owned().unwrap();
        let second = auth.gate.clone().try_acquire_owned().unwrap();
        assert!(matches!(
            auth.login("127.0.0.1".parse().unwrap(), "admin".into(), "aegis".into())
                .await,
            Err(AuthError::Busy)
        ));
        assert!(!dir.path().join(HASH_FILE).exists());
        drop((first, second));
        assert_eq!(auth.gate.available_permits(), 2);
        assert_eq!(
            AuthError::Unavailable.message(),
            "Administrator authentication is temporarily unavailable"
        );
    }

    #[test]
    fn hash_parser_rejects_arguments_and_unsupported_costs() {
        for value in [
            "",
            "$6$x$abc",
            "$6$rounds=1$x$abc",
            "$6$rounds=100000$-bad$abc",
            "$6$rounds=999999999$x$abc",
        ] {
            assert!(hash_salt(value).is_err());
        }
        assert!(!valid_password("line\nbreak", 1));
        assert!(!valid_password(&"a".repeat(129), 1));
        assert!(!constant_equal(b"a", b"aa"));
    }
    #[tokio::test]
    async fn default_login_rotation_and_session_revocation() {
        let dir = tempfile::tempdir().unwrap();
        let auth = AuthService::new(dir.path(), false);
        let peer = "127.0.0.1".parse().unwrap();
        assert!(auth
            .login(peer, "root".into(), "aegis".into())
            .await
            .is_err());
        let first = auth
            .login(peer, "admin".into(), "aegis".into())
            .await
            .unwrap();
        assert!(first.default_password && auth.authenticate(&first.token));
        auth.change_password("wrong".into(), "different-password-123".into())
            .await
            .err()
            .unwrap();
        auth.change_password("aegis".into(), "different-password-123".into())
            .await
            .unwrap();
        assert!(!auth.authenticate(&first.token));
        assert!(!auth.status().default_password);
        assert!(auth
            .login(peer, "admin".into(), "aegis".into())
            .await
            .is_err());
        let second = auth
            .login(peer, "admin".into(), "different-password-123".into())
            .await
            .unwrap();
        assert!(auth.authenticate(&second.token));
        auth.logout(&second.token);
        assert!(!auth.authenticate(&second.token));
        let restarted = AuthService::new(dir.path(), false);
        assert!(restarted
            .login(peer, "admin".into(), "different-password-123".into())
            .await
            .is_ok());
    }
    #[tokio::test]
    async fn login_attempt_budget_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let auth = AuthService::new(dir.path(), false);
        let peer = "127.0.0.1".parse().unwrap();
        for _ in 0..12 {
            assert!(matches!(
                auth.login(peer, "admin".into(), "".into()).await,
                Err(AuthError::Invalid)
            ));
        }
        assert!(matches!(
            auth.login(peer, "admin".into(), "aegis".into()).await,
            Err(AuthError::RateLimited)
        ));
    }
}
