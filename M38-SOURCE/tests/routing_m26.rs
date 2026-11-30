//! Exercise durable automatic assignments through the controller's real reservation API.
use aegis::{ai::ProviderConfig, policy::Evidence, routing::Task, runtime::{now, Runtime}};

fn provider(id: &str, task: Task) -> ProviderConfig {
    let mut p = ProviderConfig::example();
    p.id = id.to_owned();
    p.task = task;
    p
}

fn event(id: &str, source: &str, kind: &str) -> Evidence {
    Evidence {
        id: id.into(), timestamp: now(), source: source.into(), kind: kind.into(),
        src_ip: "192.168.50.25".into(), dst_ip: "203.0.113.77".into(), severity: 9,
        summary: "Synthetic routing regression".into(),
    }
}

#[test]
fn specialists_and_general_share_budget_but_only_receive_their_assigned_events() {
    let d = tempfile::tempdir().unwrap();
    let rt = Runtime::open(d.path(), false, "/unused/nft".into()).unwrap();
    let mut policy = rt.snapshot().unwrap().policy;
    let revision = policy.revision;
    policy.ai.mode = "autonomous".into();
    let change = rt.replace_policy(policy, revision).unwrap();
    rt.confirm(change["commit_id"].as_str().unwrap()).unwrap();
    let assignments = vec![provider("general",Task::Default),provider("network",Task::Network),
        provider("malware",Task::Malware), provider("offline",Task::Manual)];
    rt.set_providers(assignments, rt.snapshot().unwrap().generation).unwrap();
    rt.ingest(vec![event("flow","suricata","flow"),event("alert","suricata","alert"),
                   event("verdict","clamav","malware"),event("foreign","operator_import","alert")]).unwrap();
    for (id,expected) in [("general","flow"),("network","alert"),("malware","verdict")] {
        let (_,_,events) = rt.reserve_inference(id,true).unwrap();
        assert_eq!(events.len(),1);
        assert_eq!(events[0].id, expected);
    }
    assert!(rt.reserve_inference("offline",true).is_err());
    let state = rt.snapshot().unwrap();
    assert_eq!(state.task_runs.len(),3);
    assert_eq!(state.inference_requests.len(),3);
    drop(rt);
    let rt = Runtime::open(d.path(),false,"/unused/nft".into()).unwrap();
    for id in ["general","network","malware"] {
        assert!(rt.reserve_inference(id,true).is_err());
    }
    let generation = rt.snapshot().unwrap().generation;
    assert!(rt.set_providers(vec![provider("a",Task::Network),provider("b",Task::Network)],generation).is_err());
    rt.set_providers(vec![provider("offline",Task::Manual)],generation).unwrap();
    assert!(rt.snapshot().unwrap().task_runs.is_empty());
    assert!(rt.reserve_inference("offline",true).is_err());
}

#[test]
fn legacy_configs_keep_general_routing_and_wire_identity() {
    let p = ProviderConfig::example();
    let json = serde_json::to_value(&p).unwrap();
    assert!(json.get("task").is_none());
    let decoded: ProviderConfig = serde_json::from_value(json).unwrap();
    assert_eq!(decoded.task,Task::Default);
}
