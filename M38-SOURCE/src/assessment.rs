//! Bounded qualification jobs. Reports are separate from authoritative policy,
//! evidence and actions. No function in this module applies a proposal.
use crate::{
    qualification as q,
    runtime::{self, Runtime},
    storage,
};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::watch;

pub const MAX_RUN_SECONDS: u64 = 300;
const MAX_RETAINED_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    schema_version: u32,
    id: String,
    kind: String,
    status: String,
    started_at: u64,
    finished_at: Option<u64>,
    completed_cases: usize,
    total_cases: usize,
    corpus: q::ReplayCorpus,
    policy_sha256: String,
    provider: Option<q::ProviderBinding>,
    report: Option<q::ReplayReport>,
    error: Option<String>,
}

fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Check the outer record as well as its independently hashed report. A valid
/// report cannot turn a reference fixture into a purported provider run merely
/// by changing an unhashed display label in latest.json.
fn validate_run(run: &Run) -> Result<()> {
    q::validate_corpus_shape(&run.corpus).map_err(anyhow::Error::msg)?;
    if run.schema_version != 1
        || run.total_cases != run.corpus.cases.len()
        || run.completed_cases > run.total_cases
        || !valid_token(&run.id)
        || !valid_digest(&run.policy_sha256)
        || ![
            "running",
            "completed",
            "cancelled",
            "interrupted",
            "failed",
            "timed_out",
        ]
        .contains(&run.status.as_str())
        || !["provider", "reference_fixture", "supplied_observations"].contains(&run.kind.as_str())
        || run
            .error
            .as_ref()
            .is_some_and(|e| e.is_empty() || e.len() > 512 || e.chars().any(char::is_control))
        || (run.kind == "provider") != run.provider.is_some()
        || (run.status == "running") != run.finished_at.is_none()
        || (run.kind != "provider" && run.status != "completed")
        || (run.status == "completed" && run.error.is_some())
        || (run.status == "running" && run.error.is_some())
    {
        bail!("invalid retained qualification record");
    }
    if run.kind == "reference_fixture" && run.corpus.provenance.kind != q::ProvenanceKind::Synthetic
    {
        bail!("reference fixture has non-synthetic provenance");
    }
    if let Some(p) = &run.provider {
        if !valid_token(&p.id)
            || !valid_digest(&p.configuration_sha256)
            || p.model.is_empty()
            || p.model.len() > 256
            || p.model.chars().any(char::is_control)
            || !["ollama", "openai_compatible", "anthropic", "gemini", "copilot_studio"].contains(&p.kind.as_str())
            || !(1..=120).contains(&p.timeout_seconds)
        {
            bail!("invalid retained provider binding");
        }
    }
    match &run.report {
        Some(report) => {
            q::validate_report_integrity(report).map_err(anyhow::Error::msg)?;
            if report.bindings.corpus_sha256
                != q::canonical_sha256(&run.corpus).map_err(anyhow::Error::msg)?
                || report.bindings.policy_sha256 != run.policy_sha256
                || report.bindings.provider != run.provider
                || report.corpus_id != run.corpus.id
                || report.corpus_version != run.corpus.version
                || report.provenance != run.corpus.provenance
                || report.cases.len() != run.total_cases
                || run.completed_cases != run.total_cases.saturating_sub(report.metrics.not_run)
                || !report
                    .cases
                    .iter()
                    .zip(&run.corpus.cases)
                    .all(|(result, case)| result.case_id == case.id && result.label == case.label)
                || (run.status == "completed"
                    && run.kind != "supplied_observations"
                    && !report.complete)
            {
                bail!("retained qualification report and run disagree");
            }
        }
        None => {
            if run.completed_cases != 0
                || run.kind != "provider"
                || !["running", "interrupted", "failed"].contains(&run.status.as_str())
            {
                bail!("qualification result is missing its report");
            }
        }
    }
    Ok(())
}

/// Replace progress only after evaluation succeeds. Callers must stop the run
/// on Err; a failed evaluator cannot erase the last validated partial report.
fn evaluate_progress(
    run: &mut Run,
    policy: &crate::policy::Policy,
    observations: &[q::CaseObservation],
) -> Result<()> {
    let report = q::evaluate(&run.corpus, policy, run.provider.clone(), observations)
        .map_err(anyhow::Error::msg)?;
    run.completed_cases = run.total_cases - report.metrics.not_run;
    run.report = Some(report);
    Ok(())
}

fn record_provider_observation(
    run: &mut Run,
    policy: &crate::policy::Policy,
    observations: &mut Vec<q::CaseObservation>,
    observation: q::CaseObservation,
) -> Result<()> {
    if !["running", "cancelled", "timed_out"].contains(&run.status.as_str()) {
        bail!("qualification no longer accepts provider observations");
    }
    observations.push(observation);
    if let Err(error) = evaluate_progress(run, policy, observations) {
        observations.pop();
        run.status = "failed".into();
        run.error = Some("Qualification report validation failed; no further requests were sent. The last validated partial report is retained.".into());
        return Err(error);
    }
    Ok(())
}

#[derive(Default)]
struct State {
    run: Option<Run>,
    cancel: Option<watch::Sender<bool>>,
    storage_error: Option<String>,
}

#[derive(Clone)]
pub struct Assessment {
    dir: PathBuf,
    inner: Arc<Mutex<State>>,
}

impl Assessment {
    pub fn new(state: &Path) -> Self {
        let dir = state.join("qualification");
        let mut inner = State::default();
        let path = dir.join("latest.json");
        if path.exists() {
            let loaded = (|| -> Result<Run> {
                let bytes = storage::read_bounded(&path, MAX_RETAINED_BYTES)?;
                let run: Run = serde_json::from_slice(&bytes)?;
                validate_run(&run)?;
                Ok(run)
            })();
            match loaded {
                Ok(mut run) => {
                    if run.status == "running" {
                        run.status = "interrupted".into();
                        run.finished_at = Some(runtime::now());
                        run.error = Some("Service restarted during this evaluation; no remaining cases were retried.".into());
                    }
                    inner.run = Some(run);
                }
                Err(_) => inner.storage_error = Some("Retained qualification data failed validation; run a new evaluation or inspect storage.".into()),
            }
        }
        Self {
            dir,
            inner: Arc::new(Mutex::new(inner)),
        }
    }

    fn save(&self, run: &Run) -> Result<()> {
        let data = serde_json::to_vec(run)?;
        if data.len() as u64 > MAX_RETAINED_BYTES {
            bail!("qualification report exceeds storage budget");
        }
        storage::private_dir(&self.dir)?;
        storage::atomic_bytes(&self.dir.join("latest.json"), &data)
    }

    fn install(&self, run: Run, cancel: Option<watch::Sender<bool>>) -> Result<()> {
        validate_run(&run)?;
        let mut state = self
            .inner
            .lock()
            .map_err(|_| anyhow!("qualification lock unavailable"))?;
        if state.cancel.is_some() {
            bail!("a qualification run is already active");
        }
        // Durability is established before any model request is allowed.
        self.save(&run)?;
        state.run = Some(run);
        state.cancel = cancel;
        state.storage_error = None;
        Ok(())
    }

    pub fn status(&self, rt: &Runtime) -> Result<Value> {
        let (run, storage_error) = {
            let s = self
                .inner
                .lock()
                .map_err(|_| anyhow!("qualification lock unavailable"))?;
            (s.run.clone(), s.storage_error.clone())
        };
        let snapshot = rt.snapshot()?;
        let current_policy = q::canonical_sha256(&snapshot.policy).map_err(anyhow::Error::msg)?;
        let current_match = run.as_ref().is_some_and(|r| {
            r.policy_sha256 == current_policy
                && r.provider.as_ref().is_none_or(|p| {
                    snapshot
                        .providers
                        .iter()
                        .find(|x| x.id == p.id)
                        .and_then(|x| q::provider_binding(x).ok())
                        .as_ref()
                        == Some(p)
                })
                && r.report
                    .as_ref()
                    .is_none_or(|x| x.bindings.engine_version == crate::VERSION)
        });
        let summary = run.as_ref().map(|r| json!({
            "id":r.id,"kind":r.kind,"status":r.status,"started_at":r.started_at,
            "finished_at":r.finished_at,"completed_cases":r.completed_cases,"total_cases":r.total_cases,
            "corpus_id":r.corpus.id,"corpus_version":r.corpus.version,
            "evaluated_corpus":r.corpus,
            "policy_sha256":r.policy_sha256,"provider":r.provider,"report":r.report,"error":r.error,
            "matches_current_configuration":current_match
        }));
        Ok(json!({"run":summary,"storage_error":storage_error,
            "limits":{"max_cases":q::MAX_CASES,"max_run_seconds":MAX_RUN_SECONDS,"retained_reports":1,"shared_provider_requests_per_hour":60},
            "live_actions_applied":0,"automatically_authorizes_defense":false,
            "note":"Synthetic evaluation measures these labeled cases only. Reference fixtures know the expected answers. Reports never enable autonomous defense."}))
    }

    pub fn replay(
        &self,
        rt: &Runtime,
        expected_revision: u64,
        corpus: Option<q::ReplayCorpus>,
        observations: Option<Vec<q::CaseObservation>>,
    ) -> Result<Value> {
        let snapshot = rt.snapshot()?;
        if snapshot.policy.revision != expected_revision {
            bail!("policy revision changed; refresh qualification");
        }
        let at = runtime::now();
        let custom = corpus.is_some();
        let corpus = match corpus {
            Some(x) => x,
            None => q::built_in_corpus(&snapshot.policy, at).map_err(anyhow::Error::msg)?,
        };
        let supplied = observations.is_some();
        if custom && !supplied {
            bail!("custom corpora require supplied observations");
        }
        let observations = match observations {
            Some(x) => x,
            None => {
                q::fixture_observations(&corpus, &snapshot.policy).map_err(anyhow::Error::msg)?
            }
        };
        let report = q::evaluate(&corpus, &snapshot.policy, None, &observations)
            .map_err(anyhow::Error::msg)?;
        let run = Run {
            schema_version: 1,
            id: runtime::new_id("qualification"),
            kind: if supplied {
                "supplied_observations"
            } else {
                "reference_fixture"
            }
            .into(),
            status: "completed".into(),
            started_at: at,
            finished_at: Some(runtime::now()),
            completed_cases: corpus.cases.len() - report.metrics.not_run,
            total_cases: corpus.cases.len(),
            policy_sha256: q::canonical_sha256(&snapshot.policy).map_err(anyhow::Error::msg)?,
            corpus,
            provider: None,
            report: Some(report),
            error: None,
        };
        rt.administrative("qualification_replay_requested", || self.install(run, None))?;
        self.status(rt)
    }

    pub fn cancel(&self, id: &str) -> Result<Value> {
        let state = self
            .inner
            .lock()
            .map_err(|_| anyhow!("qualification lock unavailable"))?;
        let run = state.run.as_ref().context("no qualification run")?;
        if run.id != id {
            bail!("qualification identity changed; refresh");
        }
        let sender = state
            .cancel
            .as_ref()
            .context("qualification is not running")?;
        sender.send_replace(true);
        Ok(json!({"id":id,"cancellation_requested":true,"live_actions_applied":0}))
    }

    pub async fn start_provider(
        &self,
        rt: &Runtime,
        provider_id: &str,
        expected_revision: u64,
        expected_provider_hash: &str,
    ) -> Result<Value> {
        let permit = rt
            .inference_gate
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow!("another inference or qualification run is active"))?;
        let snapshot = rt.snapshot()?;
        if snapshot.policy.revision != expected_revision {
            bail!("policy revision changed; refresh qualification");
        }
        let provider = snapshot
            .providers
            .iter()
            .find(|p| p.id == provider_id)
            .context("provider not found")?
            .clone();
        let binding = q::provider_binding(&provider).map_err(anyhow::Error::msg)?;
        if binding.configuration_sha256 != expected_provider_hash {
            bail!("provider configuration changed; refresh qualification");
        }
        let at = runtime::now();
        let corpus = q::built_in_corpus(&snapshot.policy, at).map_err(anyhow::Error::msg)?;
        if corpus
            .cases
            .iter()
            .any(|c| c.evidence.len() > provider.max_evidence_items)
        {
            bail!("provider evidence budget is too small for this corpus");
        }
        let evaluation_policy =
            q::evaluation_policy(&snapshot.policy).map_err(anyhow::Error::msg)?;
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let mut run = Run {
            schema_version: 1,
            id: runtime::new_id("qualification"),
            kind: "provider".into(),
            status: "running".into(),
            started_at: at,
            finished_at: None,
            completed_cases: 0,
            total_cases: corpus.cases.len(),
            policy_sha256: q::canonical_sha256(&snapshot.policy).map_err(anyhow::Error::msg)?,
            corpus: corpus.clone(),
            provider: Some(binding.clone()),
            report: None,
            error: None,
        };
        rt.administrative("qualification_provider_requested", || {
            self.install(run.clone(), Some(cancel_tx))
        })?;
        // Always give the durable running marker its task owner, even if a
        // concurrent runtime failure prevents constructing the HTTP response.
        let response = self.status(rt);
        let this = self.clone();
        let rt = rt.clone();
        // The run owns the existing shared inference permit. Its filesystem
        // and Runtime bookkeeping must not block the async control workers.
        let handle = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            handle.block_on(async move {
                let _permit = permit;
                let deadline = tokio::time::Instant::now() + Duration::from_secs(MAX_RUN_SECONDS);
                let mut observations = Vec::new();
                let credential = crate::provider_credentials::resolve(rt.directory(), &provider);
                if credential.is_err() {
                    run.status = "failed".into();
                    run.error = Some("Provider credential store is unavailable.".into());
                }
                let credential = credential.ok();
                for case in &corpus.cases {
                    if run.status != "running" {
                        break;
                    }
                    if *cancel_rx.borrow() {
                        run.status = "cancelled".into();
                        break;
                    }
                    if tokio::time::Instant::now() >= deadline {
                        run.status = "timed_out".into();
                        break;
                    }
                    if let Err(_) = rt.reserve_qualification(&provider, &snapshot.policy, &case.id) {
                        run.status = "interrupted".into();
                        run.error=Some("Configuration, maintenance state, storage, or the shared provider budget changed. Remaining cases were not sent.".into());
                        break;
                    }
                    let Some(resolved) = &credential else {
                        break;
                    };
                    if crate::provider_credentials::revision_for(rt.directory(), &provider).ok()
                        != Some(resolved.revision)
                    {
                        run.status = "interrupted".into();
                        run.error =
                            Some("Provider credential changed. Remaining cases were not sent.".into());
                        break;
                    }
                    let credential = resolved.value.as_deref();
                    let began = Instant::now();
                    let result = tokio::select! {
                        biased;
                        _ = cancel_rx.changed() => {run.status="cancelled".into();None},
                        _ = tokio::time::sleep_until(deadline) => {run.status="timed_out".into();None},
                        value = crate::worker::propose_isolated_at(&provider,&evaluation_policy,&case.evidence,credential,case.reference_time) => Some(value),
                    };
                    if crate::provider_credentials::revision_for(rt.directory(), &provider).ok()
                        != Some(resolved.revision)
                    {
                        // Even the last response must belong to the credential
                        // generation that authorized the request. Do not publish
                        // an old-generation observation after rotation/removal.
                        run.status = "interrupted".into();
                        run.error = Some("Provider credential changed while a request was running; its response was discarded.".into());
                        break;
                    }
                    let observation = if let Some(value) = result {
                        q::observation_from_provider(
                            &case.id,
                            began.elapsed().as_millis().min(u64::MAX as u128) as u64,
                            value,
                        )
                    } else {
                        q::CaseObservation {
                            case_id: case.id.clone(),
                            elapsed_ms: began.elapsed().as_millis().min(u64::MAX as u128) as u64,
                            response: if run.status == "timed_out" {
                                q::CaseResponse::Timeout
                            } else {
                                q::CaseResponse::Cancelled
                            },
                        }
                    };
                    if record_provider_observation(
                        &mut run,
                        &snapshot.policy,
                        &mut observations,
                        observation,
                    )
                    .is_err()
                    {
                        break;
                    }
                    if run.status != "running" {
                        break;
                    }
                    if this.update(&run, false).is_err() {
                        run.status = "failed".into();
                        run.error = Some(
                            "Qualification persistence failed; no further requests were sent.".into(),
                        );
                        break;
                    }
                }
                if run.status == "running" {
                    run.status = "completed".into();
                }
                run.finished_at = Some(runtime::now());
                if run.report.is_none() {
                    // Even an early credential/cancellation failure gets a truthful
                    // all-unrun report, without retrying a rejected observation.
                    if evaluate_progress(&mut run, &snapshot.policy, &[]).is_err() {
                        run.status = "failed".into();
                        run.error = Some("Qualification report validation failed.".into());
                    }
                }
                let _ = this.update(&run, true);
            })
        });
        response
    }

    fn update(&self, run: &Run, finished: bool) -> Result<()> {
        validate_run(run)?;
        let mut state = self
            .inner
            .lock()
            .map_err(|_| anyhow!("qualification lock unavailable"))?;
        if state.run.as_ref().map(|r| r.id.as_str()) != Some(run.id.as_str()) {
            bail!("qualification identity changed");
        }
        let saved = self.save(run);
        state.run = Some(run.clone());
        if finished {
            state.cancel = None;
        }
        state.storage_error = saved.as_ref().err().map(|_| "Latest qualification result could not be saved; inspect storage before relying on retained results.".into());
        saved
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluator_failure_preserves_valid_progress_and_stops_new_observations() {
        let dir = tempfile::tempdir().unwrap();
        let rt = Runtime::open(dir.path(), false, "/usr/sbin/nft".into()).unwrap();
        let policy = rt.snapshot().unwrap().policy;
        let corpus = q::built_in_corpus(&policy, runtime::now()).unwrap();
        let mut run = Run {
            schema_version: 1,
            id: "test-provider-run".into(),
            kind: "provider".into(),
            status: "running".into(),
            started_at: runtime::now(),
            finished_at: None,
            completed_cases: 0,
            total_cases: corpus.cases.len(),
            corpus: corpus.clone(),
            policy_sha256: q::canonical_sha256(&policy).unwrap(),
            provider: Some(q::provider_binding(&crate::ai::ProviderConfig::example()).unwrap()),
            report: None,
            error: None,
        };
        let observation = q::CaseObservation {
            case_id: corpus.cases[0].id.clone(),
            elapsed_ms: 1,
            response: q::CaseResponse::Abstain,
        };
        let mut observations = Vec::new();
        record_provider_observation(&mut run, &policy, &mut observations, observation.clone())
            .unwrap();
        let validated_report = serde_json::to_value(&run.report).unwrap();
        let invalid = q::CaseObservation {
            case_id: "unknown-case".into(),
            ..observation.clone()
        };
        assert!(
            record_provider_observation(&mut run, &policy, &mut observations, invalid).is_err()
        );
        assert_eq!(run.status, "failed");
        assert_eq!(run.completed_cases, 1);
        assert_eq!(serde_json::to_value(&run.report).unwrap(), validated_report);
        assert_eq!(observations, vec![observation.clone()]);
        assert!(
            record_provider_observation(&mut run, &policy, &mut observations, observation).is_err()
        );
        assert_eq!(observations.len(), 1);
        run.finished_at = Some(runtime::now());
        validate_run(&run).unwrap();
    }

    #[test]
    fn successful_save_clears_a_previous_storage_error() {
        let dir = tempfile::tempdir().unwrap();
        let rt = Runtime::open(dir.path(), false, "/usr/sbin/nft".into()).unwrap();
        let assessment = Assessment::new(dir.path());
        assessment
            .replay(&rt, rt.snapshot().unwrap().policy.revision, None, None)
            .unwrap();
        let run = assessment.inner.lock().unwrap().run.clone().unwrap();
        let path = dir.path().join("qualification/latest.json");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(assessment.update(&run, true).is_err());
        assert!(assessment.status(&rt).unwrap()["storage_error"].is_string());
        std::fs::remove_dir(&path).unwrap();
        assessment.update(&run, true).unwrap();
        assert!(assessment.status(&rt).unwrap()["storage_error"].is_null());
        assert_eq!(
            Assessment::new(dir.path()).status(&rt).unwrap()["run"]["id"],
            run.id
        );
    }
}
