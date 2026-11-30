//! Local, bounded novelty detection over native Suricata flow observations.
//! A score is a triage hint. It is never itself evidence for the policy broker.
use crate::policy::Evidence;
use anyhow::{bail, Result};
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::IpAddr};

const BINS: usize = 10;
const HOST_LIMIT: usize = 256;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Minute {
    minute: u64,
    bits: [[u64; 2]; 2],
}

#[repr(C)]
#[derive(Default)]
struct Reading {
    minute: u64,
    state: u32,
    samples: u32,
    flags: u32,
    observed: [u32; 2],
    median: [u32; 2],
    threshold: [u32; 2],
}

const _: () = assert!(std::mem::size_of::<Minute>() == 40);
const _: () = assert!(std::mem::size_of::<Reading>() == 48);

extern "C" {
    fn aegis_behavior_observe(bins: *mut Minute, timestamp: u64, now: u64, flow: u8, peer: u8);
    fn aegis_behavior_read(bins: *const Minute, now: u64, reading: *mut Reading);
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    last_seen: u64,
    bins: [Minute; BINS],
}

impl Profile {
    fn read(&self, at: u64) -> Reading {
        let mut r = Reading::default();
        // Both repr(C) layouts match behavior_model.h. The callee reads ten
        // initialized bins and writes a single Reading without retaining pointers.
        unsafe { aegis_behavior_read(self.bins.as_ptr(), at, &mut r) };
        r
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Model {
    hosts: BTreeMap<IpAddr, Profile>,
    capacity_skips: u64,
}

impl Model {
    pub fn validate(&self) -> Result<()> {
        if self.hosts.len() > HOST_LIMIT {
            bail!("behavior host budget exceeded");
        }
        for p in self.hosts.values() {
            if p.last_seen == 0 || p.bins[(p.last_seen / 60 % BINS as u64) as usize].minute != p.last_seen / 60 {
                bail!("invalid behavior model watermark");
            }
            for (index, b) in p.bins.iter().enumerate() {
                let flow = b.bits[0] != [0, 0];
                let peers = b.bits[1] != [0, 0];
                if flow != peers
                    || (!flow && b.minute != 0)
                    || (flow && (b.minute % BINS as u64 != index as u64 || b.minute > p.last_seen / 60))
                {
                    bail!("invalid behavior model bucket");
                }
            }
        }
        Ok(())
    }

    pub fn observe(&mut self, e: &Evidence, at: u64) {
        if e.source != "suricata" || e.kind != "flow" || e.timestamp == 0
            || e.timestamp > at || at - e.timestamp > 60 || e.dst_ip.is_empty()
        {
            return;
        }
        let Ok(host) = e.src_ip.parse::<IpAddr>() else { return };
        // Keep active baselines stable under a burst of previously unseen hosts.
        if self.hosts.len() >= HOST_LIMIT && !self.hosts.contains_key(&host) {
            let oldest = self.hosts.iter()
                .filter(|(_, p)| at.saturating_sub(p.last_seen) >= BINS as u64 * 60)
                .min_by_key(|(_, p)| p.last_seen)
                .map(|(address, _)| *address);
            if let Some(key) = oldest {
                self.hosts.remove(&key);
            } else {
                self.capacity_skips = self.capacity_skips.saturating_add(1);
                return;
            }
        }
        let p = self.hosts.entry(host).or_default();
        if p.last_seen > at { return; }
        let flow = digest(&SHA256, e.id.as_bytes()).as_ref()[0];
        let peer = digest(&SHA256, e.dst_ip.as_bytes()).as_ref()[0];
        // The callee only mutates the selected bin within this ten-element array.
        unsafe { aegis_behavior_observe(p.bins.as_mut_ptr(), e.timestamp, at, flow, peer) };
        p.last_seen = p.last_seen.max(e.timestamp);
    }

    pub(crate) fn elevated_minutes(&self, at: u64) -> BTreeMap<String, u64> {
        self.hosts.iter().filter_map(|(host, p)| {
            if p.last_seen > at || at.saturating_sub(p.last_seen) >= 120 { return None; }
            let r = p.read(at);
            (r.state == 3).then(|| (host.to_string(), r.minute))
        }).collect()
    }

    pub(crate) fn describe_elevated(&self, host: &str, at: u64) -> Option<String> {
        let p = self.hosts.get(&host.parse::<IpAddr>().ok()?)?;
        let r = p.read(at);
        (r.state == 3).then(|| format!(
            "Elevated minute {} UTC (epoch seconds), {} reference minutes. Flow slots {} (threshold {}), peer slots {} (threshold {}).",
            r.minute * 60, r.samples, r.observed[0], r.threshold[0], r.observed[1], r.threshold[1]))
    }

    pub fn report(&self, enabled: bool, at: u64) -> serde_json::Value {
        use serde_json::json;
        let mut profiles = Vec::new();
        let mut counts = [0usize; 4];
        if enabled {
            for (host, p) in &self.hosts {
                let r = if p.last_seen <= at && at - p.last_seen < 120 {
                    p.read(at)
                } else { Reading::default() };
                counts[r.state as usize] += 1;
                if r.state > 0 { profiles.push((host, p, r)); }
            }
        }
        profiles.sort_by_key(|(host, p, r)| (
            std::cmp::Reverse(r.state), std::cmp::Reverse(r.flags.count_ones()),
            std::cmp::Reverse(p.last_seen), **host,
        ));
        let rows: Vec<_> = profiles.iter().map(|(host, p, r)| {
            let history: Vec<_> = (0..=8u64).rev().map(|age| {
                let minute = r.minute.checked_sub(age)?;
                let b = &p.bins[(minute % BINS as u64) as usize];
                if b.minute != minute || b.bits[0] == [0, 0] { return None; }
                Some(b.bits.map(|words| words[0].count_ones() + words[1].count_ones()))
            }).collect();
            let state = ["stale", "warming", "monitoring", "elevated"][r.state as usize];
            json!({"host":host, "window_start":r.minute * 60, "state":state,
                "samples":r.samples, "observed":r.observed, "median":r.median, "threshold":r.threshold,
                "flags":r.flags, "history":history})
        }).collect();
        json!({"schema":1, "enabled":enabled, "as_of":at, "stale":counts[0], "warming":counts[1],
            "monitoring":counts[2], "elevated":counts[3], "host_limit":HOST_LIMIT,
            "capacity_skips":self.capacity_skips, "active":profiles.len(), "rows":rows})
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hint {
    evidence_id: String,
    minute_start: u64,
    reference_minutes: u32,
    flow_peer_occupancy: [u32; 2],
    reference_median: [u32; 2],
    review_threshold: [u32; 2],
}

impl Model {
    pub fn hints(&self, evidence: &[Evidence], at: u64) -> Vec<Hint> {
        let mut hosts = std::collections::BTreeSet::new();
        evidence.iter().filter_map(|e| {
            if e.source != "suricata" || e.kind != "flow" { return None; }
            let host = e.src_ip.parse::<IpAddr>().ok()?;
            if hosts.contains(&host) { return None; }
            let p = self.hosts.get(&host)?;
            if p.last_seen > at || at - p.last_seen >= 120 { return None; }
            let r = p.read(at);
            if r.state != 3 || r.minute != e.timestamp / 60 { return None; }
            hosts.insert(host);
            Some(Hint {
                evidence_id: e.id.clone(), minute_start: r.minute * 60, reference_minutes: r.samples,
                flow_peer_occupancy: r.observed, reference_median: r.median, review_threshold: r.threshold,
            })
        }).take(16).collect()
    }
}

pub fn valid_hints(hints: &[Hint], evidence: &[Evidence], at: u64) -> bool {
    hints.len() <= 16 && hints.iter().all(|h| {
        (6..=8).contains(&h.reference_minutes)
            && h.minute_start % 60 == 0 && h.minute_start <= at && at - h.minute_start < 120
            && h.flow_peer_occupancy.iter().all(|v| (1..=128).contains(v))
            && h.reference_median.iter().all(|v| (1..=128).contains(v))
            && (0..2).all(|i| h.review_threshold[i] > h.reference_median[i] && h.review_threshold[i] <= 896)
            && (0..2).any(|i| h.flow_peer_occupancy[i] >= h.review_threshold[i])
            && evidence.iter().any(|e| e.id == h.evidence_id && e.kind == "flow" && e.source == "suricata"
                && e.timestamp / 60 == h.minute_start / 60 && e.timestamp <= at)
    })
}

const CACHE: &str = "behavior-cache-v1.json";
const CACHE_LIMIT: u64 = 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint<T> {
    schema: u8,
    saved_at: u64,
    generation: u64,
    anchor: String,
    model: T,
}

pub(crate) struct Tracker {
    pub model: Model,
    last_attempt: u64,
    pub cache_status: &'static str,
}

impl Tracker {
    pub fn open(dir: &std::path::Path, state: &crate::runtime::Snapshot, at: u64) -> Self {
        let read = || -> Result<Option<Checkpoint<Model>>> {
            let path = dir.join(CACHE);
            match std::fs::symlink_metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.into()),
                Ok(meta) if !meta.is_file() => bail!("invalid model cache file"),
                _ => {}
            }
            let c: Checkpoint<Model> = serde_json::from_slice(&crate::storage::read_bounded(&path, CACHE_LIMIT)?)?;
            if c.schema != 1 || c.saved_at > at || at - c.saved_at >= 600 || c.generation > state.generation
                || c.model.hosts.values().any(|p| p.last_seen > c.saved_at)
                || !state.evidence.iter().any(|e| e.source == "suricata" && e.kind == "flow"
                    && serde_json::to_vec(e).is_ok_and(|v| crate::storage::digest(&v) == c.anchor))
            {
                bail!("model cache is stale or belongs to a different evidence history");
            }
            c.model.validate()?;
            Ok(Some(c))
        };
        match read() {
            Ok(Some(c)) => {
                let mut model = c.model;
                if state.policy.adaptive.enabled {
                    for e in &state.evidence {
                        if e.timestamp >= c.saved_at { model.observe(e, at); }
                    }
                }
                Self { model, last_attempt: c.saved_at, cache_status: "restored" }
            }
            result => Self {
                model: Model::default(), last_attempt: 0,
                cache_status: if result.is_ok() { "new" } else { "relearning" },
            },
        }
    }

    pub fn committed(&mut self, dir: &std::path::Path, events: &[Evidence], generation: u64, at: u64) {
        let mut anchor = None;
        for e in events {
            if e.timestamp <= at && at - e.timestamp <= 60 {
                self.model.observe(e, at);
                anchor = Some(e);
            }
        }
        let Some(anchor) = anchor else { return };
        if at >= self.last_attempt && at - self.last_attempt < 30 { return; }
        self.last_attempt = at;
        let save = || -> Result<()> {
            let c = Checkpoint { schema: 1, saved_at: at, generation,
                anchor: crate::storage::digest(&serde_json::to_vec(anchor)?), model: &self.model };
            let bytes = serde_json::to_vec(&c)?;
            if bytes.len() as u64 > CACHE_LIMIT { bail!("behavior cache exceeds limit"); }
            crate::storage::atomic_bytes(&dir.join(CACHE), &bytes)
        };
        self.cache_status = if save().is_ok() { "saved" } else { "write_failed" };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{policy::Policy, runtime::Snapshot};

    fn flow(t: u64, id: usize, host: &str) -> Evidence {
        Evidence {
            id: format!("flow-{t}-{id}"),
            timestamp: t,
            source: "suricata".into(),
            kind: "flow".into(),
            src_ip: host.into(),
            dst_ip: format!("198.51.100.{}", id % 250 + 1),
            severity: 1,
            summary: "Synthetic flow observation".into(),
        }
    }

    #[test]
    fn only_fresh_native_flows_train_and_hints_are_bound_to_the_same_host_minute() {
        let mut model = Model::default();
        let host = "2001:db8::7";
        let start = 6000;
        for minute in 0..6 {
            let t = start + minute * 60;
            model.observe(&flow(t, 0, host), t);
        }
        let t = start + 360;
        let events: Vec<_> = (0..50).map(|id| flow(t, id, host)).collect();
        let mut fake = events[0].clone();
        fake.source = "operator_import".into();
        for e in &events {
            model.observe(e, t + 61);
        }
        model.observe(&fake, t);
        assert!(model.elevated_minutes(t).is_empty());
        for e in &events {
            model.observe(e, t);
        }
        let hints = model.hints(&events, t);
        assert_eq!(hints.len(), 1);
        assert!(valid_hints(&hints, &events, t));
        assert!(!valid_hints(&hints, &[fake], t));
        assert!(!valid_hints(&hints, &events, t + 120));
        assert!(model.report(false, t)["rows"].as_array().unwrap().is_empty());
        assert_eq!(model.report(true, t)["elevated"], 1);
    }

    #[test]
    fn capacity_retains_active_hosts_and_expires_idle_profiles() {
        let mut model = Model::default();
        for n in 0..HOST_LIMIT {
            model.observe(&flow(6000, 1, &format!("2001:db8::{:x}", n + 1)), 6000);
        }
        model.observe(&flow(6000, 1, "192.0.2.7"), 6000);
        assert_eq!(model.capacity_skips, 1);
        assert_eq!(model.hosts.len(), HOST_LIMIT);
        model.observe(&flow(6600, 1, "192.0.2.7"), 6600);
        assert_eq!(model.hosts.len(), HOST_LIMIT);
        assert!(model.hosts.contains_key(&"192.0.2.7".parse::<IpAddr>().unwrap()));
        model.validate().unwrap();
    }

    #[test]
    fn cache_requires_matching_committed_evidence_and_degrades_independently() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Snapshot::new(Policy::example());
        let mut tracker = Tracker::open(dir.path(), &s, 6000);
        assert_eq!(tracker.cache_status, "new");
        s.evidence.push(flow(6000, 0, "192.0.2.7"));
        tracker.committed(dir.path(), &s.evidence, s.generation, 6000);
        assert_eq!(tracker.cache_status, "saved");
        assert_eq!(Tracker::open(dir.path(), &s, 6001).cache_status, "restored");
        assert_eq!(Tracker::open(dir.path(), &s, 6600).cache_status, "relearning");
        s.evidence.clear();
        assert_eq!(Tracker::open(dir.path(), &s, 6001).cache_status, "relearning");
        std::fs::write(dir.path().join(CACHE), b"truncated").unwrap();
        assert_eq!(Tracker::open(dir.path(), &s, 6001).cache_status, "relearning");
        let bytes = serde_json::to_value(&s).unwrap();
        assert!(bytes["adaptive_memory"].get("behavior").is_none());
    }
}
