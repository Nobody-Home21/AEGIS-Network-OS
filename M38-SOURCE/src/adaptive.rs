//! Persistent evidence-derived learning. Learned patterns can propose only the
//! same bounded actions as every other analyst; they never author executable
//! code, alter management access, or promote their own feedback to ground truth.
use crate::{
    policy::{Evidence, Policy, Proposal},
    storage,
};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const MAX_FEEDBACK_INCIDENTS: usize = 64;
const MAX_FEEDBACK_OBSERVATIONS: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct AdaptiveConfig {
    pub enabled: bool,
    pub pattern_limit: usize,
    pub retention_seconds: u64,
    pub corroboration_window_seconds: u64,
    pub minimum_content_objects: usize,
    pub cross_sensor_containment: bool,
    pub verified_pattern_containment: bool,
}
impl Default for AdaptiveConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            pattern_limit: 256,
            retention_seconds: 604800,
            corroboration_window_seconds: 120,
            minimum_content_objects: 3,
            cross_sensor_containment: true,
            verified_pattern_containment: true,
        }
    }
}
pub fn validate(c: &AdaptiveConfig) -> Result<()> {
    if !(1..=512).contains(&c.pattern_limit)
        || !(3600..=2592000).contains(&c.retention_seconds)
        || !(10..=3600).contains(&c.corroboration_window_seconds)
        || !(2..=16).contains(&c.minimum_content_objects)
    {
        bail!("adaptive learning limits are out of bounds");
    }
    Ok(())
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pattern {
    pub id: String,
    pub source: String,
    pub kind: String,
    pub signature: String,
    pub first_seen: u64,
    pub last_seen: u64,
    pub observations: u64,
    pub hosts: Vec<String>,
    pub evidence_ids: Vec<String>,
    pub confirmed_incidents: Vec<String>,
    pub rejected_incidents: Vec<String>,
    /// Exact constituent observations for independently confirmed incidents.
    /// Legacy labels remain readable, but cannot authorize a learned response
    /// until two disjoint incidents have these receipts. Receipts never rotate:
    /// a full ledger refuses new promotion rather than forgetting spent evidence.
    #[serde(default)]
    pub feedback_incidents: Option<Vec<FeedbackIncident>>,
    pub preferred_action: Option<String>,
    pub suppress_until: u64,
    pub severity_ewma_milli: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedbackIncident {
    pub id: String,
    pub observations: Vec<String>,
}
fn feedback_identity(pattern: &str, observations: &[String]) -> String {
    storage::digest(
        serde_json::to_string(&(pattern, observations))
            .expect("bounded strings always serialize")
            .as_bytes(),
    )
}
impl Pattern {
    fn independently_confirmed(&self) -> usize {
        self.feedback_incidents
            .as_ref()
            .map(|receipts| {
                receipts
                    .iter()
                    .filter(|r| self.confirmed_incidents.contains(&r.id))
                    .count()
            })
            .unwrap_or(0)
    }
    fn verified_action(&self) -> Option<&str> {
        if self.independently_confirmed() >= 2 && self.rejected_incidents.is_empty() {
            self.preferred_action.as_deref()
        } else {
            None
        }
    }
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Memory {
    pub patterns: Vec<Pattern>,
    pub seen_events: Vec<String>,
    pub last_observed: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatternContext {
    pub id: String,
    pub signature: String,
    pub confirmed_incidents: usize,
    pub rejected_incidents: usize,
    pub preferred_action: Option<String>,
    pub suppress_until: u64,
}
pub fn validate_context(items: &[PatternContext]) -> Result<()> {
    if items.len() > 32 {
        bail!("learned context exceeds pattern budget");
    }
    for item in items {
        if !crate::geo::valid_digest(&item.id)
            || item.signature.len() > 180
            || !item
                .signature
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
            || item.confirmed_incidents > 64
            || item.rejected_incidents > 64
            || item
                .preferred_action
                .as_deref()
                .is_some_and(|v| !matches!(v, "block_host" | "block_destination"))
        {
            bail!("invalid learned context");
        }
    }
    Ok(())
}
fn trusted(e: &Evidence) -> bool {
    (e.source == "suricata" && e.kind == "alert") || (e.source == "clamav" && e.kind == "malware")
}
pub fn signature(e: &Evidence) -> Option<String> {
    if !trusted(e) {
        return None;
    }
    let value = if e.source == "suricata" {
        let rest = e.summary.strip_prefix("Suricata signature ")?;
        let (sid, _) = rest.split_once(':')?;
        if sid.is_empty()
            || sid.len() > 10
            || !sid.bytes().all(|b| b.is_ascii_digit())
            || sid == "0"
        {
            return None;
        }
        format!("sid:{sid}")
    } else {
        let rest = e.summary.strip_prefix("ClamAV signature ")?;
        let (name, _) = rest.split_once("; object ")?;
        if name.is_empty()
            || name.len() > 160
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
        {
            return None;
        }
        format!("clam:{name}")
    };
    Some(value)
}
fn identity(source: &str, kind: &str, signature: &str) -> String {
    storage::digest(format!("{source}\0{kind}\0{signature}").as_bytes())
}
impl Memory {
    pub fn context(&self, evidence: &[Evidence]) -> Vec<PatternContext> {
        let mut ids = BTreeSet::new();
        evidence
            .iter()
            .filter_map(|e| self.pattern(e))
            .filter(|p| ids.insert(p.id.clone()))
            .take(32)
            .map(|p| PatternContext {
                id: p.id.clone(),
                signature: p.signature.clone(),
                confirmed_incidents: p.confirmed_incidents.len(),
                rejected_incidents: p.rejected_incidents.len(),
                preferred_action: p.verified_action().map(str::to_string),
                suppress_until: p.suppress_until,
            })
            .collect()
    }
    pub fn validate(&self) -> Result<()> {
        if self.patterns.len() > 512 || self.seen_events.len() > 2048 {
            bail!("adaptive memory exceeds bounds");
        }
        let mut ids = BTreeSet::new();
        for p in &self.patterns {
            if !ids.insert(&p.id)
                || p.id != identity(&p.source, &p.kind, &p.signature)
                || p.signature.len() > 180
                || p.hosts.len() > 64
                || p.evidence_ids.len() > 32
                || p.confirmed_incidents.len() > 64
                || p.rejected_incidents.len() > 64
                || p.preferred_action
                    .as_deref()
                    .is_some_and(|a| !matches!(a, "block_host" | "block_destination"))
                || p.severity_ewma_milli > 10000
                || p.first_seen > p.last_seen
            {
                bail!("invalid adaptive pattern");
            }
            for host in &p.hosts {
                host.parse::<std::net::IpAddr>()?;
            }
            if let Some(receipts) = &p.feedback_incidents {
                let mut observations = BTreeSet::new();
                if receipts.len() > MAX_FEEDBACK_INCIDENTS {
                    bail!("adaptive feedback incident ledger exceeds bounds");
                }
                for receipt in receipts {
                    if receipt.observations.is_empty()
                        || receipt.observations.len() > 16
                        || receipt.id != feedback_identity(&p.id, &receipt.observations)
                        || !receipt
                            .observations
                            .windows(2)
                            .all(|pair| pair[0] < pair[1])
                        || receipt.observations.iter().any(|event| {
                            !crate::geo::valid_digest(event) || !observations.insert(event)
                        })
                    {
                        bail!("invalid or overlapping adaptive feedback receipt");
                    }
                }
                if observations.len() > MAX_FEEDBACK_OBSERVATIONS {
                    bail!("adaptive feedback observation ledger exceeds bounds");
                }
            }
        }
        Ok(())
    }
    pub fn observe(&mut self, c: &AdaptiveConfig, e: &Evidence, at: u64) {
        if !c.enabled
            || e.timestamp > at
            || at.saturating_sub(e.timestamp) > c.corroboration_window_seconds
            || self.seen_events.contains(&e.id)
        {
            return;
        }
        let Some(signature) = signature(e) else {
            return;
        };
        let id = identity(&e.source, &e.kind, &signature);
        self.patterns.retain(|p| {
            at.saturating_sub(p.last_seen) <= c.retention_seconds || p.suppress_until > at
        });
        if !self.patterns.iter().any(|p| p.id == id) {
            if self.patterns.len() >= c.pattern_limit {
                self.patterns.sort_by_key(|p| p.last_seen);
                self.patterns.remove(0);
            }
            self.patterns.push(Pattern {
                id: id.clone(),
                source: e.source.clone(),
                kind: e.kind.clone(),
                signature,
                first_seen: e.timestamp,
                last_seen: e.timestamp,
                observations: 0,
                hosts: vec![],
                evidence_ids: vec![],
                confirmed_incidents: vec![],
                rejected_incidents: vec![],
                feedback_incidents: Some(vec![]),
                preferred_action: None,
                suppress_until: 0,
                severity_ewma_milli: u32::from(e.severity) * 1000,
            });
        }
        let p = self.patterns.iter_mut().find(|p| p.id == id).unwrap();
        p.observations = p.observations.saturating_add(1);
        p.last_seen = p.last_seen.max(e.timestamp);
        p.severity_ewma_milli = (p.severity_ewma_milli * 7 + u32::from(e.severity) * 1000) / 8;
        if p.hosts.len() < 64
            && !p.hosts.contains(&e.src_ip)
            && e.src_ip.parse::<std::net::IpAddr>().is_ok()
        {
            p.hosts.push(e.src_ip.clone());
        }
        p.evidence_ids.push(e.id.clone());
        if p.evidence_ids.len() > 32 {
            p.evidence_ids.remove(0);
        }
        self.seen_events.push(e.id.clone());
        if self.seen_events.len() > 2048 {
            self.seen_events.remove(0);
        }
        self.last_observed = at;
    }
    pub fn feedback(&mut self, proposal: &Proposal, label: &str, evidence: &[Evidence], at: u64) {
        if !matches!(label, "true_positive" | "false_positive")
            || (label == "true_positive"
                && !matches!(proposal.action.as_str(), "block_host" | "block_destination"))
        {
            return;
        }
        let mut observations: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for e in evidence
            .iter()
            .filter(|e| proposal.evidence_ids.contains(&e.id))
        {
            if let Some(signature) = signature(e) {
                observations
                    .entry(identity(&e.source, &e.kind, &signature))
                    .or_default()
                    .insert(storage::digest(observation(e).as_bytes()));
            }
        }
        for p in self.patterns.iter_mut() {
            let Some(events) = observations.get(&p.id) else {
                continue;
            };
            let events: Vec<_> = events.iter().cloned().collect();
            let incident = feedback_identity(&p.id, &events);
            p.rejected_incidents.retain(|id| id != &incident);
            if label == "false_positive" {
                p.confirmed_incidents.retain(|id| id != &incident);
                p.rejected_incidents.push(incident.clone());
                p.suppress_until = at.saturating_add(86400);
                p.preferred_action = None;
            }
            if label == "true_positive" {
                let receipts = p.feedback_incidents.get_or_insert_with(Vec::new);
                if !receipts.iter().any(|r| r.id == incident) {
                    let consumed: BTreeSet<_> = receipts
                        .iter()
                        .flat_map(|r| r.observations.iter())
                        .collect();
                    // Any overlap belongs to an already counted incident.
                    // A subset, superset, reordering, new proposal ID or renamed
                    // evidence ID cannot manufacture a second confirmation.
                    if events.is_empty()
                        || events.len() > 16
                        || events.iter().any(|event| consumed.contains(event))
                        || receipts.len() >= MAX_FEEDBACK_INCIDENTS
                        || consumed.len() + events.len() > MAX_FEEDBACK_OBSERVATIONS
                    {
                        continue;
                    }
                    receipts.push(FeedbackIncident {
                        id: incident.clone(),
                        observations: events,
                    });
                }
                p.confirmed_incidents.retain(|id| id != &incident);
                p.confirmed_incidents.push(incident);
                if p.independently_confirmed() >= 2 && p.rejected_incidents.is_empty() {
                    p.preferred_action = Some(proposal.action.clone());
                } else {
                    p.preferred_action = None;
                }
            }
            if p.confirmed_incidents.len() > 64 {
                p.confirmed_incidents.remove(0);
            }
            if p.rejected_incidents.len() > 64 {
                p.rejected_incidents.remove(0);
            }
        }
    }
    pub fn pattern<'a>(&'a self, e: &Evidence) -> Option<&'a Pattern> {
        let signature = signature(e)?;
        let key = identity(&e.source, &e.kind, &signature);
        self.patterns.iter().find(|p| p.id == key)
    }
}
pub(crate) fn zone(p: &Policy, ip: &str) -> Option<String> {
    let ip = ip.parse::<std::net::IpAddr>().ok()?;
    p.effective_interfaces()
        .iter()
        .find(|i| {
            p.ai.allowed_zones.contains(&i.zone)
                && i.addresses
                    .iter()
                    .any(|n| n.parse::<ipnet::IpNet>().is_ok_and(|n| n.contains(&ip)))
        })
        .map(|i| i.zone.clone())
}
fn observation(e: &Evidence) -> String {
    // Repeated attempts at the same malware object do not manufacture distinct
    // AV corroboration. Suricata also keeps the existing timestamp/tuple bound.
    if e.source == "clamav" {
        format!("{}:{}", e.src_ip, e.summary)
    } else {
        format!(
            "{}:{}:{}:{}:{}",
            e.source, e.timestamp, e.src_ip, e.dst_ip, e.summary
        )
    }
}
pub fn proposals(p: &Policy, memory: &Memory, evidence: &[Evidence], at: u64) -> Vec<Proposal> {
    unseen_proposals(p, memory, evidence, at, |_| false)
}

pub(crate) fn unseen_proposals(p: &Policy, memory: &Memory, evidence: &[Evidence], at: u64,
    recorded: impl Fn(&str) -> bool) -> Vec<Proposal> {
    let c = &p.adaptive;
    if !c.enabled || !matches!(p.ai.mode.as_str(), "defend" | "autonomous") {
        return vec![];
    }
    let required = p.ai.required_evidence_count.max(2);
    let fresh: Vec<_> = evidence
        .iter()
        .filter(|e| {
            trusted(e)
                && e.timestamp <= at
                && at - e.timestamp
                    <= c.corroboration_window_seconds
                        .min(p.ai.evidence_max_age_seconds)
                && e.severity >= p.ai.min_severity
                && memory.pattern(e).is_none_or(|m| m.suppress_until <= at)
        })
        .collect();
    let mut groups: BTreeMap<(String, String, String), Vec<&Evidence>> = BTreeMap::new();
    for e in &fresh {
        let Some(zone) = zone(p, &e.src_ip) else {
            continue;
        };
        if c.cross_sensor_containment || e.source == "clamav" {
            groups
                .entry(("block_host".into(), e.src_ip.clone(), zone.clone()))
                .or_default()
                .push(e);
        }
        if c.verified_pattern_containment {
            if let Some(action) = memory
                .pattern(e)
                .and_then(|m| m.verified_action().map(str::to_string))
            {
                let target = if action == "block_host" {
                    &e.src_ip
                } else {
                    &e.dst_ip
                };
                if !target.is_empty() {
                    groups
                        .entry((action, target.clone(), zone))
                        .or_default()
                        .push(e);
                }
            }
        }
    }
    let mut out = Vec::new();
    for ((action, target, zone), events) in groups {
        let mut seen = BTreeSet::new();
        let events: Vec<_> = events
            .into_iter()
            .filter(|e| seen.insert(observation(e)))
            .collect();
        if events.len() < required {
            continue;
        }
        // Select the actual witnesses before imposing the receipt cap. A busy IDS
        // may have filled the first sixteen slots before the malware verdict arrived.
        let known: Vec<_> = events.iter().copied().filter(|e| c.verified_pattern_containment &&
            memory.pattern(e).is_some_and(|m| m.verified_action() == Some(action.as_str())))
            .take(16).collect();
        let malware: Vec<_> = events.iter().copied().filter(|e| e.source == "clamav").take(16).collect();
        let packet = events.iter().copied().find(|e| e.source == "suricata");
        let cross = packet.zip(malware.first().copied());
        let (witnesses, explanation) = if known.len() >= required {
            (known, "Operator-verified learned pattern matched fresh independent evidence")
        } else if let Some((ids, av)) = cross.filter(|_| c.cross_sensor_containment && action == "block_host") {
            let mut selected = vec![ids, av];
            selected.extend(events.iter().copied().filter(|e| e.id != ids.id && e.id != av.id).take(14));
            (selected, "Independent packet and malware sensors corroborate activity by this host")
        } else if action == "block_host" && malware.len() >= c.minimum_content_objects.max(required) {
            (malware, "Repeated distinct malicious downloads justify temporary client containment")
        } else {
            continue;
        };
        let ids: Vec<_> = witnesses.iter().map(|e| e.id.clone()).collect();
        let id = format!(
            "adaptive-{}",
            &storage::digest(format!("{action}:{target}:{zone}:{}", ids.join(",")).as_bytes())
                [..24]
        );
        if recorded(&id) { continue; }
        out.push(Proposal {
            id,
            policy_revision: p.revision,
            action,
            target,
            zone,
            duration_seconds: p.ai.max_duration_seconds.min(300),
            reason: explanation.into(),
            evidence_ids: ids,
        });
        if out.len() >= 8 {
            break;
        }
    }
    out
}

pub fn content_evidence(rows: &[Value], at: u64) -> Vec<Evidence> {
    rows.iter()
        .filter_map(|r| {
            if r["event_type"] != "aegis_content_scan"
                || r["verdict"]["verdict"] != "malware"
                || r["malicious_bytes_released"] != false
            {
                return None;
            }
            let timestamp = r["timestamp"].as_u64()?;
            if timestamp > at || at - timestamp > 3600 {
                return None;
            }
            let src = r["src_ip"].as_str()?;
            src.parse::<std::net::IpAddr>().ok()?;
            let signature = r["verdict"]["signature"].as_str()?;
            let sha = r["verdict"]["sha256"]
                .as_str()
                .or_else(|| r["verdict"]["object_sha256"].as_str())?;
            if !crate::geo::valid_digest(sha)
                || signature.len() > 160
                || !signature
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
            {
                return None;
            }
            let e = Evidence {
                id: format!(
                    "av-{}",
                    &storage::digest(serde_json::to_string(r).ok()?.as_bytes())[..32]
                ),
                timestamp,
                source: "clamav".into(),
                kind: "malware".into(),
                src_ip: src.into(),
                dst_ip: String::new(),
                severity: 9,
                summary: format!("ClamAV signature {signature}; object {sha}; delivery blocked"),
            };
            e.validate().ok()?;
            Some(e)
        })
        .take(64)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn evidence(id: &str, sid: u32, source: &str) -> Evidence {
        Evidence {
            id: id.into(),
            timestamp: 100,
            source: source.into(),
            kind: "alert".into(),
            src_ip: "192.168.50.20".into(),
            dst_ip: "203.0.113.2".into(),
            severity: 9,
            summary: format!("Suricata signature {sid}: example. Action: allowed"),
        }
    }
    fn feedback_proposal(events: &[Evidence]) -> Proposal {
        Proposal {
            id: "feedback-proposal".into(),
            policy_revision: 1,
            action: "block_destination".into(),
            target: events[0].dst_ip.clone(),
            zone: "lan".into(),
            duration_seconds: 60,
            reason: "Synthetic reviewed observations".into(),
            evidence_ids: events.iter().map(|e| e.id.clone()).collect(),
        }
    }
    #[test]
    fn cross_sensor_receipt_retains_the_corroborating_verdict_after_a_burst() {
        let mut p = Policy::example();
        p.ai.mode = "autonomous".into();
        let mut batch: Vec<_> = (1..=20).map(|i| evidence(&format!("ids-{i}"), i, "suricata")).collect();
        let mut av = batch[0].clone();
        av.source = "clamav".into();
        av.kind = "malware".into();
        av.id = "av-receipt".into();
        av.summary = "ClamAV signature Test; object sample".into();
        batch.push(av);
        let proposals = proposals(&p, &Memory::default(), &batch, 100);
        assert_eq!(proposals.len(),1);
        assert!(proposals[0].evidence_ids.iter().any(|id| id == "av-receipt"));
        assert!(proposals[0].evidence_ids.len() <= 16);
    }

    #[test]
    fn source_and_time_gate_learning() {
        let mut m = Memory::default();
        let c = AdaptiveConfig::default();
        m.observe(&c, &evidence("a", 7, "operator_import"), 100);
        m.observe(&c, &evidence("b", 7, "suricata"), 99);
        assert!(m.patterns.is_empty());
        m.observe(&c, &evidence("a", 7, "suricata"), 100);
        m.observe(&c, &evidence("a", 7, "suricata"), 100);
        assert_eq!(m.patterns[0].observations, 1);
        m.validate().unwrap();
    }
    #[test]
    fn repeated_feedback_does_not_self_promote() {
        let mut m = Memory::default();
        let e = evidence("a", 7, "suricata");
        m.observe(&AdaptiveConfig::default(), &e, 100);
        let mut p = Proposal {
            id: "p1".into(),
            policy_revision: 1,
            action: "block_destination".into(),
            target: e.dst_ip.clone(),
            zone: "lan".into(),
            duration_seconds: 60,
            reason: "test".into(),
            evidence_ids: vec![e.id.clone()],
        };
        m.feedback(&p, "true_positive", &[e.clone()], 100);
        m.feedback(&p, "true_positive", &[e.clone()], 100);
        assert!(m.patterns[0].preferred_action.is_none());
        p.id = "p2".into();
        m.feedback(&p, "true_positive", &[e.clone()], 100);
        assert!(m.patterns[0].preferred_action.is_none());
        assert_eq!(m.patterns[0].confirmed_incidents.len(), 1);
        let mut independent = e.clone();
        independent.id = "independent".into();
        independent.timestamp = 101;
        p.evidence_ids = vec![independent.id.clone()];
        m.feedback(&p, "true_positive", &[independent.clone()], 101);
        assert_eq!(
            m.patterns[0].preferred_action.as_deref(),
            Some("block_destination")
        );
        m.feedback(&p, "false_positive", &[independent], 100);
        assert!(m.patterns[0].preferred_action.is_none());
        assert_eq!(m.patterns[0].suppress_until, 86500);
    }
    #[test]
    fn accepted_overlapping_subsets_cannot_manufacture_independent_incidents() {
        let mut policy = Policy::example();
        policy.ai.mode = "defend".into();
        let events: Vec<_> = (0..5)
            .map(|n| {
                let mut e = evidence(&format!("native-{n}"), 7, "suricata");
                e.timestamp += n;
                e
            })
            .collect();
        let mut memory = Memory::default();
        for event in &events {
            memory.observe(&policy.adaptive, event, 110);
        }
        for selection in [&events[..3], &events[..2], &events[1..3], &events[..4]] {
            let proposal = feedback_proposal(selection);
            crate::policy::validate_proposal(&policy, &proposal, &events, &[], 110).unwrap();
            memory.feedback(&proposal, "true_positive", &events, 110);
            assert_eq!(memory.patterns[0].confirmed_incidents.len(), 1);
            assert!(memory.patterns[0].verified_action().is_none());
            // State restoration must not reopen the subset/recombination gap.
            memory = serde_json::from_slice(&serde_json::to_vec(&memory).unwrap()).unwrap();
            memory.validate().unwrap();
        }
        let mut renamed = events[..3].to_vec();
        for event in &mut renamed {
            event.id.push_str("-new-id");
        }
        memory.feedback(&feedback_proposal(&renamed), "true_positive", &renamed, 110);
        assert_eq!(memory.patterns[0].confirmed_incidents.len(), 1);
        // Previously rejected overlapping proposals did not consume unrelated
        // new observations; this wholly disjoint accepted incident is eligible.
        let independent = feedback_proposal(&events[3..]);
        crate::policy::validate_proposal(&policy, &independent, &events, &[], 110).unwrap();
        memory.feedback(&independent, "true_positive", &events, 110);
        assert_eq!(memory.patterns[0].confirmed_incidents.len(), 2);
        assert_eq!(
            memory.patterns[0].verified_action(),
            Some("block_destination")
        );
        memory.validate().unwrap();
    }
    #[test]
    fn legacy_labels_remain_readable_without_unproven_response_authority() {
        let mut memory = Memory::default();
        let mut events = vec![evidence("a", 7, "suricata"), evidence("b", 7, "suricata")];
        events[1].timestamp = 101;
        for event in &events {
            memory.observe(&AdaptiveConfig::default(), event, 101);
            memory.feedback(
                &feedback_proposal(std::slice::from_ref(event)),
                "true_positive",
                &events,
                101,
            );
        }
        assert_eq!(
            memory.patterns[0].verified_action(),
            Some("block_destination")
        );
        let mut legacy = serde_json::to_value(&memory).unwrap();
        legacy["patterns"][0]
            .as_object_mut()
            .unwrap()
            .remove("feedback_incidents");
        let mut restored: Memory = serde_json::from_value(legacy).unwrap();
        restored.validate().unwrap();
        assert_eq!(restored.patterns[0].confirmed_incidents.len(), 2);
        assert!(restored.context(&events)[0].preferred_action.is_none());
        let mut policy = Policy::example();
        policy.ai.mode = "autonomous".into();
        assert!(proposals(&policy, &restored, &events, 101).is_empty());
        for (index, event) in events.iter().enumerate() {
            restored.feedback(
                &feedback_proposal(std::slice::from_ref(event)),
                "true_positive",
                &events,
                101,
            );
            assert_eq!(restored.patterns[0].independently_confirmed(), index + 1);
        }
        assert_eq!(restored.patterns[0].confirmed_incidents.len(), 2);
        assert_eq!(
            restored.patterns[0].verified_action(),
            Some("block_destination")
        );
    }
    #[test]
    fn bounded_receipts_never_evict_observations_to_reopen_old_feedback() {
        let mut memory = Memory::default();
        let mut first = vec![];
        for group in 0..9 {
            let events: Vec<_> = (0..16)
                .map(|index| {
                    let n = group * 16 + index;
                    let mut e = evidence(&format!("event-{n}"), 7, "suricata");
                    e.timestamp += n;
                    e
                })
                .collect();
            for event in &events {
                memory.observe(&AdaptiveConfig::default(), event, event.timestamp);
            }
            memory.feedback(&feedback_proposal(&events), "true_positive", &events, 300);
            if group == 0 {
                first = events;
            }
        }
        assert_eq!(memory.patterns[0].confirmed_incidents.len(), 8);
        let retained = memory.patterns[0].feedback_incidents.clone().unwrap();
        assert_eq!(
            retained.iter().map(|r| r.observations.len()).sum::<usize>(),
            MAX_FEEDBACK_OBSERVATIONS
        );
        memory.feedback(&feedback_proposal(&first), "false_positive", &first, 300);
        assert_eq!(memory.patterns[0].confirmed_incidents.len(), 7);
        memory.feedback(&feedback_proposal(&first), "true_positive", &first, 301);
        assert_eq!(memory.patterns[0].confirmed_incidents.len(), 8);
        assert_eq!(memory.patterns[0].suppress_until, 86700);
        memory.validate().unwrap();
        let mut invalid = memory.clone();
        invalid.patterns[0]
            .feedback_incidents
            .as_mut()
            .unwrap()
            .push(retained[0].clone());
        assert!(
            invalid.validate().is_err(),
            "overlapping persisted receipts accepted"
        );
    }
    #[test]
    fn learned_pattern_still_needs_fresh_exact_evidence() {
        let mut p = Policy::example();
        p.ai.mode = "autonomous".into();
        let mut m = Memory::default();
        let e1 = evidence("e1", 7, "suricata");
        let mut e2 = evidence("e2", 7, "suricata");
        e2.timestamp = 101;
        for e in [&e1, &e2] {
            m.observe(&p.adaptive, e, 101);
        }
        let events = vec![e1, e2];
        for event in &events {
            m.feedback(
                &feedback_proposal(std::slice::from_ref(event)),
                "true_positive",
                &events,
                101,
            );
        }
        let proposals = proposals(&p, &m, &events, 101);
        assert_eq!(proposals.len(), 1);
        crate::policy::validate_proposal(&p, &proposals[0], &events, &[], 101).unwrap();
        assert!(self::proposals(&p, &m, &events, 500).is_empty());
        m.patterns[0].suppress_until = 200;
        assert!(self::proposals(&p, &m, &events, 101).is_empty());
    }
    #[test]
    fn feedback_on_rejected_action_cannot_corrupt_persistent_memory() {
        let mut memory = Memory::default();
        for index in 0..2 {
            let mut event = evidence(&format!("event-{index}"), 7, "suricata");
            event.timestamp = 100 + index;
            memory.observe(&AdaptiveConfig::default(), &event, event.timestamp);
            let proposal = Proposal {
                id: format!("rejected-{index}"),
                policy_revision: 1,
                action: "run_command".into(),
                target: event.dst_ip.clone(),
                zone: "lan".into(),
                duration_seconds: 60,
                reason: "rejected action fixture".into(),
                evidence_ids: vec![event.id.clone()],
            };
            memory.feedback(&proposal, "true_positive", &[event], 102);
        }
        assert_eq!(memory.patterns[0].confirmed_incidents.len(), 0);
        assert!(memory.patterns[0].preferred_action.is_none());
        let restored: Memory =
            serde_json::from_slice(&serde_json::to_vec(&memory).unwrap()).unwrap();
        restored.validate().unwrap();
    }
    #[test]
    fn nonmalware_degradation_never_becomes_malicious_evidence() {
        let rows = vec![
            serde_json::json!({"event_type":"aegis_content_scan","timestamp":100,"src_ip":"192.168.50.20","malicious_bytes_released":false,"verdict":{"verdict":"scanner_unavailable","signature":"Error","sha256":"0".repeat(64)}}),
        ];
        assert!(content_evidence(&rows, 100).is_empty());
    }
}
