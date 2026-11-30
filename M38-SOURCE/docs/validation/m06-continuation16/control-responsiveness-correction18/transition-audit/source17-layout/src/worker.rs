//! OS-isolated model inference. This process boundary complements, rather than
//! replaces, deterministic authorization in the privileged policy broker.
//!
//! The worker receives a bounded evidence snapshot, not the state directory,
//! administrator token, actuator API, or a command-execution tool.
use crate::{
    ai::{self, ProviderConfig},
    policy::{Evidence, Policy, Proposal},
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{process::Stdio, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_INPUT: usize = 1_048_576;
const MAX_OUTPUT: usize = 65_536;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerRequest {
    provider: ProviderConfig,
    policy: Policy,
    evidence: Vec<Evidence>,
    #[serde(default)]
    ca_pem: Option<String>,
    #[serde(default)]
    reference_time: Option<u64>,
    #[serde(default)]
    learned_patterns: Vec<crate::adaptive::PatternContext>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ErrorCode {
    InvalidInput,
    Credentials,
    Transport,
    Deadline,
    Budget,
    Abstained,
    OutputRejected,
    Internal,
}
impl ErrorCode {
    fn message(self) -> &'static str {
        match self {
            Self::InvalidInput => "isolated worker rejected invalid configuration or evidence",
            Self::Credentials => "configured model credential is unavailable or invalid",
            Self::Transport => "isolated provider connection, TLS, or HTTP request failed",
            Self::Deadline => "isolated provider deadline exceeded; no proposal accepted",
            Self::Budget => "isolated provider request or response exceeded its configured budget",
            Self::Abstained => "provider abstained; no action proposed",
            Self::OutputRejected => {
                "isolated worker rejected incomplete, malformed or out-of-scope model output"
            }
            Self::Internal => "isolated worker failed; diagnostic output withheld",
        }
    }
    fn from_provider(error: &str) -> Self {
        if error == "provider abstained; no action proposed" {
            Self::Abstained
        } else if error.contains("credential") {
            Self::Credentials
        } else if error.contains("deadline") {
            Self::Deadline
        } else if error.contains("budget") || error.contains("input bounds") {
            Self::Budget
        } else if error.contains("transport")
            || error.starts_with("provider returned HTTP")
            || error.contains("provider CA")
            || error.contains("hostname resolution")
        {
            Self::Transport
        } else if error.starts_with("model ")
            || error.starts_with("provider response")
            || error.starts_with("provider returned malformed")
            || error.starts_with("provider returned an error")
        {
            Self::OutputRejected
        } else {
            Self::InvalidInput
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum WorkerResponse {
    Proposal { proposal: Proposal },
    NoAction { code: ErrorCode },
}

/// Spawns the installed executable's hidden worker entry point. Only the
/// selected provider credential is inherited. No API/management token is sent.
pub async fn propose_isolated(
    provider: &ProviderConfig,
    policy: &Policy,
    evidence: &[Evidence],
) -> std::result::Result<Proposal, String> {
    propose_isolated_with_credential(provider, policy, evidence, None).await
}

/// A restored secret is passed only to the selected child; never change the
/// multithreaded daemon's process environment to load a configuration backup.
pub async fn propose_isolated_with_credential(
    provider: &ProviderConfig,
    policy: &Policy,
    evidence: &[Evidence],
    credential: Option<&str>,
) -> std::result::Result<Proposal, String> {
    propose_isolated_at(
        provider,
        policy,
        evidence,
        credential,
        crate::runtime::now(),
    )
    .await
}

/// Read-only qualification uses the case's recorded clock. Live proposal
/// authorization still uses the broker's current clock, independently.
pub async fn propose_isolated_at(
    provider: &ProviderConfig,
    policy: &Policy,
    evidence: &[Evidence],
    credential: Option<&str>,
    reference_time: u64,
) -> std::result::Result<Proposal, String> {
    propose_isolated_with_context(provider, policy, evidence, credential, reference_time, &[]).await
}

pub async fn propose_isolated_with_context(
    provider: &ProviderConfig,
    policy: &Policy,
    evidence: &[Evidence],
    credential: Option<&str>,
    reference_time: u64,
    learned_patterns: &[crate::adaptive::PatternContext],
) -> std::result::Result<Proposal, String> {
    crate::adaptive::validate_context(learned_patterns)
        .map_err(|_| ErrorCode::InvalidInput.message().to_string())?;
    provider.validate()?;
    let ca_pem = ai::read_public_ca(provider)
        .map_err(|error| ErrorCode::from_provider(&error).message().to_string())?;
    let mut child_provider = provider.clone();
    child_provider.ca_certificate = None;
    let request = WorkerRequest {
        provider: child_provider,
        policy: policy.clone(),
        evidence: evidence.to_vec(),
        ca_pem,
        reference_time: Some(reference_time),
        learned_patterns: learned_patterns.to_vec(),
    };
    let input =
        serde_json::to_vec(&request).map_err(|_| ErrorCode::InvalidInput.message().to_string())?;
    if input.len() > MAX_INPUT {
        return Err(ErrorCode::Budget.message().into());
    }
    let executable =
        std::env::current_exe().map_err(|_| ErrorCode::Internal.message().to_string())?;
    let mut command = tokio::process::Command::new(executable);
    command
        .arg("infer-worker")
        .current_dir("/")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    if let Some(name) = &provider.api_key_env {
        let secret = match credential {
            Some(value) => value.to_owned(),
            None => {
                std::env::var(name).map_err(|_| ErrorCode::Credentials.message().to_string())?
            }
        };
        if secret.is_empty() || secret.len() > 4096 {
            return Err(ErrorCode::Credentials.message().into());
        }
        command.env(name, secret);
    }
    configure_child(&mut command, provider.timeout_seconds)?;
    let mut child = command
        .spawn()
        .map_err(|_| ErrorCode::Internal.message().to_string())?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| ErrorCode::Internal.message().to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| ErrorCode::Internal.message().to_string())?;
    let result = tokio::time::timeout(Duration::from_secs(provider.timeout_seconds + 5), async {
        stdin
            .write_all(&input)
            .await
            .map_err(|_| ErrorCode::Internal)?;
        stdin.shutdown().await.map_err(|_| ErrorCode::Internal)?;
        drop(stdin);
        let mut output = Vec::with_capacity(8192);
        stdout
            .take((MAX_OUTPUT + 1) as u64)
            .read_to_end(&mut output)
            .await
            .map_err(|_| ErrorCode::Internal)?;
        if output.len() > MAX_OUTPUT {
            return Err(ErrorCode::Budget);
        }
        let status = child.wait().await.map_err(|_| ErrorCode::Internal)?;
        if !status.success() {
            return Err(ErrorCode::Internal);
        }
        let response: WorkerResponse =
            serde_json::from_slice(&output).map_err(|_| ErrorCode::OutputRejected)?;
        match response {
            WorkerResponse::Proposal { proposal } => Ok(proposal),
            WorkerResponse::NoAction { code } => Err(code),
        }
    })
    .await;
    match result {
        Ok(Ok(proposal)) => Ok(proposal),
        other => {
            // Ensure a timed-out or overproducing worker cannot outlive the call.
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            Err(match other {
                Ok(Err(code)) => code.message(),
                Err(_) => ErrorCode::Deadline.message(),
                _ => ErrorCode::Internal.message(),
            }
            .into())
        }
    }
}

#[cfg(target_os = "linux")]
fn configure_child(
    command: &mut tokio::process::Command,
    timeout: u64,
) -> std::result::Result<(), String> {
    use std::os::unix::process::CommandExt;
    let root = unsafe { libc::geteuid() } == 0;
    // Only async-signal-safe libc operations may run between fork and exec.
    unsafe {
        command.as_std_mut().pre_exec(move || {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let core = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            let files = libc::rlimit {
                rlim_cur: 64,
                rlim_max: 64,
            };
            let cpu = libc::rlimit {
                rlim_cur: timeout + 3,
                rlim_max: timeout + 4,
            };
            let memory = libc::rlimit {
                rlim_cur: 512 * 1024 * 1024,
                rlim_max: 512 * 1024 * 1024,
            };
            for (resource, limits) in [
                (libc::RLIMIT_CORE, core),
                (libc::RLIMIT_NOFILE, files),
                (libc::RLIMIT_CPU, cpu),
                (libc::RLIMIT_AS, memory),
            ] {
                if libc::setrlimit(resource, &limits) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if root {
                if libc::prctl(libc::PR_SET_KEEPCAPS, 0, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setgroups(0, std::ptr::null()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setresgid(65532, 65532, 65532) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setresuid(65532, 65532, 65532) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn configure_child(
    _command: &mut tokio::process::Command,
    _timeout: u64,
) -> std::result::Result<(), String> {
    Err("OS-isolated inference currently requires Linux".into())
}

/// Hidden CLI entry point. Uses only stdout for the fixed IPC envelope.
/// Direct privileged invocation is refused, even if a caller bypasses the
/// normal spawning function.
pub async fn run_worker() -> Result<()> {
    if !worker_is_unprivileged() {
        return write_response(WorkerResponse::NoAction {
            code: ErrorCode::InvalidInput,
        })
        .await;
    }
    let mut input = Vec::with_capacity(8192);
    if tokio::io::stdin()
        .take((MAX_INPUT + 1) as u64)
        .read_to_end(&mut input)
        .await
        .is_err()
    {
        return write_response(WorkerResponse::NoAction {
            code: ErrorCode::InvalidInput,
        })
        .await;
    }
    if input.len() > MAX_INPUT {
        return write_response(WorkerResponse::NoAction {
            code: ErrorCode::Budget,
        })
        .await;
    }
    let request: WorkerRequest = match serde_json::from_slice(&input) {
        Ok(value) => value,
        Err(_) => {
            return write_response(WorkerResponse::NoAction {
                code: ErrorCode::InvalidInput,
            })
            .await
        }
    };
    if request.provider.ca_certificate.is_some() {
        return write_response(WorkerResponse::NoAction {
            code: ErrorCode::InvalidInput,
        })
        .await;
    }
    let response = match ai::propose_with_ca_at_context(
        &request.provider,
        &request.policy,
        &request.evidence,
        request.ca_pem.as_deref(),
        request.reference_time.unwrap_or_else(crate::runtime::now),
        &request.learned_patterns,
    )
    .await
    {
        Ok(proposal) => WorkerResponse::Proposal { proposal },
        Err(error) => WorkerResponse::NoAction {
            code: ErrorCode::from_provider(&error),
        },
    };
    write_response(response).await
}

#[cfg(target_os = "linux")]
fn worker_is_unprivileged() -> bool {
    if unsafe { libc::geteuid() } == 0 {
        return false;
    }
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return false;
    }
    // Prevent other processes under the worker identity from inspecting its
    // credentials or evidence through ptrace/proc after worker initialization.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return false;
    }
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    ["CapEff:", "CapPrm:", "CapAmb:"].iter().all(|field| {
        status
            .lines()
            .find(|line| line.starts_with(field))
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
            == Some(0)
    })
}

#[cfg(not(target_os = "linux"))]
fn worker_is_unprivileged() -> bool {
    false
}

async fn write_response(response: WorkerResponse) -> Result<()> {
    let mut output =
        serde_json::to_vec(&response).context("cannot encode isolated worker result")?;
    if output.len() > MAX_OUTPUT {
        output = serde_json::to_vec(&WorkerResponse::NoAction {
            code: ErrorCode::Budget,
        })?;
    }
    output.push(b'\n');
    tokio::io::stdout()
        .write_all(&output)
        .await
        .context("cannot write isolated worker result")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn worker_errors_never_echo_provider_input() {
        for error in [
            "provider returned HTTP 401; secret-should-not-appear",
            "model output bad secret-should-not-appear",
            "unknown failure secret-should-not-appear",
        ] {
            assert!(!ErrorCode::from_provider(error)
                .message()
                .contains("secret-should-not-appear"));
        }
    }
    #[test]
    fn ipc_rejects_unknown_error_codes_and_extra_fields() {
        assert!(serde_json::from_str::<WorkerResponse>(
            r#"{"status":"no_action","code":"execute_shell"}"#
        )
        .is_err());
        assert!(serde_json::from_str::<WorkerResponse>(
            r#"{"status":"no_action","code":"transport","secret":"x"}"#
        )
        .is_err());
    }
}
