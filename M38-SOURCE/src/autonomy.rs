//! Local autonomous response to an elevated behavioral window corroborated by IDS alerts.
use crate::{adaptive, behavior::Model, policy::{Evidence, Proposal}, runtime::Snapshot, storage};
use std::collections::BTreeMap;
use std::net::IpAddr;

#[repr(C)]
struct AlertPair { signature: u32, peer: u32 }
extern "C" {
    fn aegis_select_alerts(pairs: *const AlertPair, count: usize, required: usize, out: *mut u16) -> usize;
}

pub(crate) const PREFIX: &str = "autohost-";

pub(crate) fn candidates(s: &Snapshot, model: &Model, at: u64) -> Vec<Proposal> {
    let policy = &s.policy;
    if s.frozen || s.pending_policy.is_some() || policy.ai.mode != "autonomous" || !policy.adaptive.enabled {
        return vec![];
    }
    let windows = model.elevated_minutes(at);
    if windows.is_empty() { return vec![]; }
    let mut groups: BTreeMap<&str, Vec<(&Evidence, AlertPair)>> = BTreeMap::new();
    let mut peers = BTreeMap::<IpAddr, u32>::new();
    let max_age = policy.ai.evidence_max_age_seconds.min(policy.adaptive.corroboration_window_seconds);
    for e in s.evidence.iter().rev() {
        if e.source != "suricata" || e.kind != "alert" || e.severity < policy.ai.min_severity
            || e.timestamp > at || at - e.timestamp > max_age
            || windows.get(&e.src_ip) != Some(&(e.timestamp / 60)) {
            continue;
        }
        let Some(sid) = adaptive::signature(e).and_then(|s| s.strip_prefix("sid:")?.parse::<u32>().ok()) else { continue };
        let Ok(peer) = e.dst_ip.parse::<IpAddr>() else { continue };
        if sid == 0 || s.adaptive_memory.pattern(e).is_some_and(|p| p.suppress_until > at) { continue; }
        let next = peers.len() as u32;
        let peer_index = *peers.entry(peer).or_insert(next);
        groups.entry(&e.src_ip).or_default().push((e, AlertPair { signature: sid, peer: peer_index }));
    }
    let required = policy.ai.required_evidence_count.max(2);
    let mut proposals = Vec::new();
    for (host, alerts) in groups {
        if alerts.len() < required { continue; }
        let Some(zone) = adaptive::zone(policy, host) else { continue };
        let minute = windows[host];
        let id = format!("{}{}", PREFIX, &storage::digest(format!("{host}/{minute}").as_bytes())[..32]);
        if s.proposals.iter().any(|r| r.proposal.id == id)
            || s.active_actions.iter().any(|a| a.expires_at > at && a.proposal.action == "block_host"
                && a.proposal.zone == zone && a.proposal.target == host) { continue; }
        let (events, pairs): (Vec<_>, Vec<_>) = alerts.into_iter().unzip();
        let mut indices = [0u16; 16];
        // The C selector reads at most 512 pairs and returns at most 16 indices into this slice.
        let n = unsafe { aegis_select_alerts(pairs.as_ptr(), pairs.len(), required, indices.as_mut_ptr()) };
        if n == 0 { continue; }
        let evidence_ids = indices[..n].iter().map(|&i| events[usize::from(i)].id.clone()).collect();
        let Some(reading) = model.describe_elevated(host, at) else { continue };
        proposals.push(Proposal {
            id, policy_revision: policy.revision, action: "block_host".into(), target: host.into(),
            zone, duration_seconds: policy.ai.max_duration_seconds.min(120), evidence_ids,
            reason: format!("{reading} Corroborated by {n} native IDS alerts spanning multiple signature IDs and destinations."),
        });
        if proposals.len() == 8 { break; }
    }
    proposals
}

pub(crate) fn report(s: &Snapshot, at: u64, failed: bool) -> serde_json::Value {
    use serde_json::json;
    let decisions: Vec<_> = s.proposals.iter().rev()
        .filter(|r| r.proposal.id.starts_with(PREFIX) && r.provider_id.is_none())
        .take(6).map(|r| {
            let p = &r.proposal;
            let active = s.active_actions.iter().find(|a| a.proposal.id == p.id);
            let status = if r.status == "active" && active.is_some_and(|a| a.expires_at <= at) {
                "expired"
            } else { r.status.as_str() };
            json!({"host":p.target,"zone":p.zone,"status":status,"time":r.created_at,
                "expires_at":active.map(|a| a.expires_at),"reason":p.reason,
                "explanation":r.explanation,"evidence_ids":p.evidence_ids})
        }).collect();
    json!({"schema":1,"last_pass_failed":failed,"quorum":s.policy.ai.required_evidence_count.max(2),
        "ttl":s.policy.ai.max_duration_seconds.min(120),"decisions":decisions,
        "active":s.active_actions.iter().filter(|a| a.expires_at > at && a.proposal.id.starts_with(PREFIX)).count(),
        "retry_after":if s.last_analysis_fingerprint.starts_with("retry-") {
            Some(s.last_analysis_at.saturating_add(60))
        } else { None }})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{policy::Policy, runtime::{self, Runtime}, storage};
    use serde_json::json;

    fn event(id: &str, t: u64, kind: &str, sid: u32, peer: usize) -> Evidence {
        Evidence { id: id.into(), timestamp: t, source: "suricata".into(), kind: kind.into(),
            src_ip: "192.168.50.20".into(), dst_ip: format!("203.0.113.{}", peer + 1),
            severity: if kind == "alert" { 9 } else { 1 },
            summary: format!("Suricata signature {sid}: synthetic fixture") }
    }

    fn learned(t: u64) -> (Model, Evidence) {
        let mut model = Model::default();
        // Observation time advances from the oldest baseline minute to the burst.
        for age in (1..=8).rev() {
            let old = t - age * 60;
            model.observe(&event("stable", old, "flow", 0, 0), old);
        }
        let mut last = event("initial", t, "flow", 0, 0);
        for i in 0..40 {
            last = event(&format!("flow-{i}"), t, "flow", 0, i);
            model.observe(&last, t);
        }
        assert_eq!(
            model.elevated_minutes(t).get(&last.src_ip),
            Some(&(t / 60)),
            "the synthetic burst must elevate the host after its eight reference minutes"
        );
        (model, last)
    }

    #[test]
    fn alert_receipts_must_match_the_model_minute_host_scope_and_diversity() {
        let t = 12005;
        let (model, _) = learned(t);
        let mut policy = Policy::example();
        policy.ai.mode = "autonomous".into();
        let mut s = Snapshot::new(policy);
        let first = event("one", t, "alert", 1, 0);
        let second = event("two", t, "alert", 2, 1);
        s.evidence = vec![first.clone(), second.clone()];
        let matches = candidates(&s, &model, t);
        assert_eq!(matches.len(), 1, "one host has both an elevated window and corroborating alerts");
        let decision = &matches[0];
        assert_eq!(decision.target, first.src_ip);
        assert_eq!(decision.duration_seconds, 120);
        assert_eq!(decision.evidence_ids.len(), 2);
        for field in ["source", "host", "minute", "severity", "sid", "peer", "future"] {
            let mut other = second.clone();
            match field {
                "source" => other.source = "operator_import".into(),
                "host" => other.src_ip = "192.168.50.22".into(),
                "minute" => other.timestamp -= 60,
                "severity" => other.severity = 1,
                "sid" => other.summary = first.summary.clone(),
                "peer" => other.dst_ip = first.dst_ip.clone(),
                "future" => other.timestamp += 1,
                _ => unreachable!(),
            }
            s.evidence[1] = other;
            assert!(candidates(&s, &model, t).is_empty(), "{field}");
        }
        s.evidence[1] = second;
        assert!(candidates(&s, &Model::default(), t).is_empty());
        assert!(candidates(&s, &model, t + 125).is_empty());
        s.policy.ai.required_evidence_count = 3;
        assert!(candidates(&s, &model, t).is_empty());
        s.policy.ai.required_evidence_count = 2;
        s.frozen = true;
        assert!(candidates(&s, &model, t).is_empty());
        s.frozen = false;
        s.policy.ai.mode = "defend".into();
        assert!(candidates(&s, &model, t).is_empty());
    }

    #[test]
    fn broker_containment_persists_across_restart_and_expires() {
        let dir = tempfile::tempdir().unwrap();
        runtime::initialize_with_mode(dir.path(), true).unwrap();
        runtime::initialize(dir.path()).unwrap();
        let t = runtime::now();
        let (model, anchor) = learned(t);
        let file = dir.path().join("state.json");
        let mut s: Snapshot = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(s.policy.ai.mode, "autonomous");
        s.evidence.push(anchor.clone());
        storage::atomic_json(&file, &s).unwrap();
        let cache = json!({"schema":1,"saved_at":t,"generation":s.generation,
            "anchor":storage::digest(&serde_json::to_vec(&anchor).unwrap()),"model":model});
        storage::atomic_json(&dir.path().join("behavior-cache-v1.json"), &cache).unwrap();
        let open = || Runtime::open(dir.path(), false, "/not-used".into()).unwrap();
        let rt = open();
        rt.ingest(vec![event("one", t, "alert", 1, 0), event("two", t, "alert", 2, 1)]).unwrap();
        rt.set_frozen(true).unwrap();
        assert_eq!(rt.local_defense().unwrap(), 0);
        rt.set_frozen(false).unwrap();
        assert_eq!(rt.local_defense().unwrap(), 1);
        assert_eq!(rt.local_defense().unwrap(), 0);
        let status = rt.status().unwrap();
        assert_eq!(status["autonomous_response"]["active"],1);
        drop(rt);
        let reopened = open();
        assert_eq!(reopened.local_defense().unwrap(), 0);
        let active = &reopened.snapshot().unwrap().active_actions[0];
        reopened.tick(active.expires_at + 1).unwrap();
        let status = reopened.status().unwrap();
        assert_eq!(status["autonomous_response"]["active"],0);
        assert_eq!(status["autonomous_response"]["decisions"][0]["status"],"expired");
    }
}

#[cfg(test)]
mod provider_tests {
    use crate::{ai::ProviderConfig, policy::Evidence, runtime::{self, Runtime, Snapshot}, storage};

    #[test]
    fn unattended_provider_spends_on_signals_and_retries_an_unchanged_timeout_once() {
        let dir = tempfile::tempdir().unwrap();
        runtime::initialize_with_mode(dir.path(), true).unwrap();
        let open = || Runtime::open(dir.path(), false, "/not-used".into()).unwrap();
        let rt = open();
        let provider = ProviderConfig::example();
        rt.set_providers(vec![provider.clone()], rt.snapshot().unwrap().generation).unwrap();
        let mut e = Evidence { id:"routine".into(), timestamp:runtime::now(), source:"suricata".into(),
            kind:"flow".into(), src_ip:"192.168.50.20".into(), dst_ip:"203.0.113.42".into(),
            severity:1, summary:"Synthetic flow".into() };
        rt.ingest(vec![e.clone()]).unwrap();
        assert!(rt.reserve_inference_ticket(&provider.id, true).is_err());
        assert!(rt.snapshot().unwrap().inference_requests.is_empty());
        e.id = "signal".into(); e.kind = "alert".into(); e.severity = 9;
        rt.ingest(vec![e]).unwrap();
        let (_, _, observed, ticket) = rt.reserve_inference_ticket(&provider.id, true).unwrap();
        assert_eq!(observed.len(), 1);
        let ticket = ticket.unwrap();
        rt.allow_deadline_retry(&ticket).unwrap();
        assert!(rt.reserve_inference_ticket(&provider.id, true).is_err());
        drop(rt);
        // Advance the durable cadence on the stopped lab to avoid a wall-clock sleep.
        let path = dir.path().join("state.json");
        let mut s: Snapshot = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        s.last_analysis_at -= 61;
        storage::atomic_json(&path,&s).unwrap();
        let rt = open();
        let (_, _, _, retry) = rt.reserve_inference_ticket(&provider.id, true).unwrap();
        assert!(retry.is_none());
        rt.allow_deadline_retry(&ticket).unwrap();
        let s = rt.snapshot().unwrap();
        assert_eq!(s.inference_requests.len(), 2);
        assert_eq!(s.last_analysis_fingerprint, format!("final-{ticket}"));
        assert!(rt.reserve_inference_ticket(&provider.id, true).is_err());
    }
}
