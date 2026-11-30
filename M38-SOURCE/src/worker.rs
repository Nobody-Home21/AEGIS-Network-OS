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
    #[serde(default)]
    behavior_hints: Vec<crate::behavior::Hint>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ErrorCode {
    InvalidInput,
    Credentials,
    Transport,
    Throttled,
    Unavailable,
    Deadline,
    Budget,
    Abstained,
    OutputRejected,
    Internal,
}
pub(crate) fn is_deadline(message: &str) -> bool {
    message == ErrorCode::Deadline.message()
}

impl ErrorCode {
    fn message(self) -> &'static str {
        match self {
            Self::InvalidInput => "isolated worker rejected invalid configuration or evidence",
            Self::Credentials => "configured model credential is unavailable or invalid",
            Self::Transport => "isolated provider connection, TLS, or HTTP request failed",
            Self::Throttled => "provider rate limit reached; no evidence was rerouted",
            Self::Unavailable => "provider service unavailable; no evidence was rerouted",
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
        } else if error == "provider returned HTTP 429; response body withheld" || error == "Direct Line returned HTTP 429" {
            Self::Throttled
        } else if ["502", "503", "504"].iter().any(|code|
            error == format!("provider returned HTTP {code}; response body withheld") || error == format!("Direct Line returned HTTP {code}")) {
            Self::Unavailable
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
    propose_isolated_with_signals(provider, policy, evidence, credential, reference_time, learned_patterns, &[]).await
}

pub(crate) async fn propose_isolated_with_signals(
    provider: &ProviderConfig,
    policy: &Policy,
    evidence: &[Evidence],
    credential: Option<&str>,
    reference_time: u64,
    learned_patterns: &[crate::adaptive::PatternContext],
    behavior_hints: &[crate::behavior::Hint],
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
        behavior_hints: behavior_hints.to_vec(),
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

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeRequest {
    provider: ProviderConfig,
    mode: ai::ProbeMode,
    ca_pem: Option<String>,
}

/// Administrator-triggered provider probes remain outside the privileged
/// controller; the child receives only the one selected temporary secret.
pub async fn probe_isolated(
    provider: &ProviderConfig,
    mode: ai::ProbeMode,
    credential: Option<&str>,
) -> std::result::Result<serde_json::Value, String> {
    provider.validate()?;
    let ca_pem = ai::read_public_ca(provider)
        .map_err(|_| "cannot load provider trust certificate".to_string())?;
    let mut child_provider = provider.clone();
    child_provider.ca_certificate = None;
    let request = ProbeRequest {provider:child_provider,mode,ca_pem};
    let payload = serde_json::to_vec(&request)
        .map_err(|_| "invalid probe request".to_owned())?;
    if payload.len()>MAX_INPUT {return Err("probe request exceeds its size limit".into());}
    let executable = std::env::current_exe().map_err(|_| "cannot start probe worker".to_owned())?;
    let mut command = tokio::process::Command::new(executable);
    command.arg("probe-worker").current_dir("/").env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .kill_on_drop(true);
    if let Some(name) = &provider.api_key_env {
        let value = match credential {
            Some(value) => value.to_owned(),
            None => std::env::var(name)
                .map_err(|_| "configured credential is unavailable".to_owned())?,
        };
        if value.is_empty()||value.len()>4096 {
            return Err("configured credential has invalid length".into());
        }
        command.env(name, value);
    }
    configure_child(&mut command,provider.timeout_seconds)?;
    let mut child=command.spawn().map_err(|_| "cannot start probe worker".to_owned())?;
    let mut stdin=child.stdin.take().ok_or("probe worker stdin unavailable")?;
    let stdout=child.stdout.take().ok_or("probe worker stdout unavailable")?;
    let outcome=tokio::time::timeout(Duration::from_secs(provider.timeout_seconds+5),async {
        stdin.write_all(&payload).await.map_err(|_|"probe worker input failed")?;
        stdin.shutdown().await.map_err(|_|"probe worker input failed")?;
        drop(stdin);
        let mut bytes=Vec::new();
        stdout.take((MAX_OUTPUT+1) as u64).read_to_end(&mut bytes).await
            .map_err(|_|"probe worker output failed")?;
        if bytes.len()>MAX_OUTPUT {return Err("probe worker response too large");}
        if !child.wait().await.map_err(|_|"probe worker wait failed")?.success() {
            return Err("probe worker exited unsuccessfully");
        }
        let value:serde_json::Value=serde_json::from_slice(&bytes)
            .map_err(|_|"probe worker returned invalid response")?;
        Ok(value)
    }).await;
    match outcome {
        Ok(Ok(v)) => {
            if let Some(error)=v.get("error").and_then(|v|v.as_str()) {
                Err(error.to_owned())
            } else {Ok(v)}
        }
        _=>{
            let _=child.start_kill();
            let _=tokio::time::timeout(Duration::from_secs(2),child.wait()).await;
            Err("provider validation deadline, transport, or worker failure".into())
        }
    }
}

pub async fn run_probe_worker() -> Result<()> {
    if !worker_is_unprivileged() {
        tokio::io::stdout().write_all(b"{\"error\":\"probe isolation failed\"}\n").await?;
        return Ok(());
    }
    let mut bytes=Vec::new();
    tokio::io::stdin().take((MAX_INPUT+1) as u64).read_to_end(&mut bytes).await?;
    let result: std::result::Result<serde_json::Value,String> = async {
        if bytes.len()>MAX_INPUT {return Err("probe input exceeds limit".into());}
        let request:ProbeRequest=serde_json::from_slice(&bytes)
            .map_err(|_|"invalid probe input".to_owned())?;
        if request.provider.ca_certificate.is_some() {return Err("probe certificate boundary violated".into());}
        request.provider.validate()?;
        ai::probe_with_ca(&request.provider,request.ca_pem.as_deref(),request.mode).await
    }.await;
    let response=match result {Ok(value)=>value,Err(error)=>{
        // Bound and redact unexpected diagnostics: error messages are generated
        // only by the controller's fixed validation/transport classes.
        let safe=if error.len()<256&&!error.contains('\n')&&!error.contains('\r'){
            error
        } else {"model probe failed; inspect endpoint configuration".into()};
        serde_json::json!({"error":safe})
    }};
    let bytes=serde_json::to_vec(&response)?;
    if bytes.len()>MAX_OUTPUT {tokio::io::stdout().write_all(b"{\"error\":\"provider probe response limit reached\"}\n").await?;}
    else {tokio::io::stdout().write_all(&bytes).await?;}
    Ok(())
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
        &request.behavior_hints,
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

#[cfg(test)]
mod m27_errors {
    use super::ErrorCode;
    #[test]
    fn classifies_service_failures_for_both_transports() {
        for status in [429, 502, 503, 504] {
            for error in [format!("provider returned HTTP {status}; response body withheld"),
                          format!("Direct Line returned HTTP {status}")] {
                let result = ErrorCode::from_provider(&error);
                assert!(matches!((status, result), (429, ErrorCode::Throttled) | (502..=504, ErrorCode::Unavailable)));
            }
        }
    }
}
