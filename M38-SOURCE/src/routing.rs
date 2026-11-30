//! Bound each automatic inference request to the sensors assigned to its provider.
use crate::{ai::ProviderConfig, policy::Evidence, runtime::Snapshot};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Task {
    #[default]
    Default,
    Network,
    Malware,
    Behavior,
    Manual,
}

impl Task {
    pub fn is_default(&self) -> bool {
        *self == Self::Default
    }

    pub fn specialist(self) -> bool {
        matches!(self, Self::Network | Self::Malware | Self::Behavior)
    }

    fn for_event(e: &Evidence) -> Option<Self> {
        match (e.source.as_str(), e.kind.as_str()) {
            ("suricata", "alert" | "tls" | "dns" | "anomaly") => Some(Self::Network),
            ("suricata", "flow") => Some(Self::Behavior),
            ("clamav", "malware") => Some(Self::Malware),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskRun {
    pub at: u64,
    pub fingerprint: String,
    pub provider: String,
}

pub fn validate(providers: &[ProviderConfig]) -> anyhow::Result<()> {
    let mut assigned = BTreeSet::new();
    for p in providers.iter().filter(|p| p.task.specialist()) {
        anyhow::ensure!(assigned.insert(p.task), "each specialist task must have a single assigned provider");
    }
    Ok(())
}

pub fn accepts(s: &Snapshot, task: Task, e: &Evidence) -> bool {
    match Task::for_event(e) {
        Some(owner) if task == Task::Default => !s.providers.iter().any(|p| p.task == owner),
        Some(owner) => task == owner,
        None => false,
    }
}

pub fn targets(s: &Snapshot) -> Vec<&ProviderConfig> {
    let mut assigned: Vec<_> = s.providers.iter().filter(|p| p.task.specialist()).collect();
    if assigned.len() < 3 {
        assigned.extend(s.providers.iter().find(|p| p.task == Task::Default));
    }
    assigned.sort_by_key(|p| s.task_runs.get(&p.task).map(|run| run.at).unwrap_or(0));
    assigned
}
