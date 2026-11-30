// Scratch-only diagnostic. Links the exact qualified release rlib; no product edits.
// All state, bearer credentials and local sockets are synthetic and removed on exit.
use aegis::{control::{self, Client, ControlRequest, Operation}, runtime::{self, Runtime}};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{fs, os::unix::fs::{MetadataExt, PermissionsExt}, path::{Path, PathBuf},
    sync::mpsc, thread, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};

struct LabDirectory(PathBuf);
impl Drop for LabDirectory {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

fn probe(executor: &tokio::runtime::Runtime, client: &Client, credential: &str,
         operation: Operation, body: Value, deadline_ms: u64, epoch: Instant,
         phase: &str, exact_pid: bool) -> Value {
    let name = format!("{operation:?}");
    let start = Instant::now();
    let request = ControlRequest { version: control::PROTOCOL_VERSION,
        credential: credential.into(), client_ip: "127.0.0.1".parse().unwrap(), operation, body };
    let outcome = executor.block_on(async {
        tokio::time::timeout(Duration::from_millis(deadline_ms), async {
            if exact_pid { client.request_from_pid(request, std::process::id()).await }
            else { client.request(request).await }
        }).await
    });
    let mut row = json!({"phase":phase, "operation":name,
        "started_ms":start.duration_since(epoch).as_millis(),
        "elapsed_ms":start.elapsed().as_millis(), "outer_deadline_ms":deadline_ms,
        "credential_logged":false, "exact_pid_checked":exact_pid});
    match outcome {
        Err(_) => { row["outcome"] = json!("client_deadline"); }
        Ok(Err(error)) => {
            row["outcome"] = json!("transport_error");
            row["error"] = json!(format!("{error:#}"));
            if let Some(io) = error.chain().find_map(|e| e.downcast_ref::<std::io::Error>()) {
                row["io_kind"] = json!(format!("{:?}", io.kind()));
                row["raw_os_error"] = json!(io.raw_os_error());
            }
        }
        Ok(Ok(response)) => {
            row["outcome"] = json!("response"); row["status"] = json!(response.status);
            if name == "Health" {
                row["expected_health_identity"] = json!(response.body["service"] == "aegis"
                    && response.body["status"] == "running" && response.body["version"] == aegis::VERSION);
            }
            if name == "ConfirmPolicy" { row["confirmed"] = response.body["confirmed"].clone(); }
            if name == "Status" { row["live_enforcement"] = response.body["live_enforcement"].clone(); }
        }
    }
    row
}

fn drive(rt: Runtime, socket: PathBuf, credential: String, uid: u32,
         label: &str, lifecycle: bool) -> Result<Value> {
    let executor = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let client = Client { socket, expected_uid: uid };
    let started = Instant::now();
    for _ in 0..200 {
        if client.socket.exists() { break; }
        thread::sleep(Duration::from_millis(10));
    }
    ensure!(client.socket.exists(), "synthetic lab socket did not appear");
    let mut rows = vec![probe(&executor, &client, "", Operation::Health, json!({}),
        2_000, started, "baseline", true)];
    rows.push(probe(&executor, &client, &credential, Operation::Status, json!({}),
        2_000, started, "baseline", false));
    ensure!(rows.iter().all(|x| x["status"] == 200), "baseline transport failed");
    ensure!(rows[1]["live_enforcement"] == false, "only lab mode is permitted");

    let (held_tx, held_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let holder_rt = rt.clone();
    let holder = thread::spawn(move || holder_rt.administrative("inert_control_lock_reproduction", || {
        held_tx.send(()).map_err(|_| anyhow::anyhow!("holder signal failed"))?;
        release_rx.recv_timeout(Duration::from_secs(20)).context("holder release deadline")?;
        Ok(())
    }));
    held_rx.recv_timeout(Duration::from_secs(3)).context("holder did not acquire runtime mutex")?;
    let locked = Instant::now();
    let release = thread::spawn(move || {
        thread::sleep(Duration::from_secs(12));
        let _ = release_tx.send(());
    });
    println!("{}", json!({"case":label,"stage":"lock_held","seconds":12,
        "live_enforcement":false,"synthetic_credentials_logged":false}));

    // The lifecycle variant compresses only the independent probe cadence and
    // its client deadline; the real server's eight slots/deadlines are unchanged.
    while locked.elapsed() < Duration::from_millis(11_500) {
        let cycle = Instant::now();
        if lifecycle {
            rows.push(probe(&executor, &client, &credential, Operation::Status, json!({}),
                200, locked, "lock_held", false));
        }
        rows.push(probe(&executor, &client, "", Operation::Health, json!({}),
            200, locked, "lock_held", false));
        if let Some(left) = Duration::from_millis(500).checked_sub(cycle.elapsed()) { thread::sleep(left); }
    }
    if lifecycle {
        // No pending policy exists in the held administrative scope: a delivered
        // request would return a structured422. A reset is a transport failure.
        rows.push(probe(&executor, &client, &credential, Operation::ConfirmPolicy,
            json!({"id":"synthetic-unmatched-confirmation"}), 200, locked, "lock_held", false));
    }
    release.join().map_err(|_| anyhow::anyhow!("release thread panicked"))?;
    holder.join().map_err(|_| anyhow::anyhow!("holder thread panicked"))??;
    let released_ms = locked.elapsed().as_millis();

    // Stage one real lab-only policy through the unchanged Runtime API, then
    // submit exactly one authenticated confirmation over the actual transport.
    // This mutation is never retried and invokes no kernel or appliance tools.
    let snapshot = rt.snapshot()?;
    let revision = snapshot.policy.revision;
    let change = rt.replace_policy(snapshot.policy, revision)?;
    let id = change["commit_id"].as_str().context("missing synthetic commit ID")?;
    rows.push(probe(&executor, &client, &credential, Operation::ConfirmPolicy,
        json!({"id":id}), 2_000, locked, "after_release", false));
    rows.push(probe(&executor, &client, "", Operation::Health, json!({}),
        2_000, locked, "after_release", true));
    let held: Vec<_> = rows.iter().filter(|v| v["phase"] == "lock_held").collect();
    let health: Vec<_> = held.iter().filter(|v| v["operation"] == "Health").collect();
    let summary = json!({"case":label,"server_async_workers":2,"client_runtime":"separate current-thread",
        "server_connection_slots":8,"source_deadlines_modified":false,"hold_released_ms":released_ms,
        "held_health_ok":health.iter().filter(|v|v["status"]==200).count(),
        "held_health_deadlines":health.iter().filter(|v|v["outcome"]=="client_deadline").count(),
        "held_health_transport_errors":health.iter().filter(|v|v["outcome"]=="transport_error").count(),
        "held_connection_resets":held.iter().filter(|v|v["raw_os_error"]==104).count(),
        "post_release_confirmed":rows.iter().any(|v|v["phase"]=="after_release" && v["operation"]=="ConfirmPolicy" && v["confirmed"]==true),
        "post_release_exact_pid_health":rows.last().unwrap()["expected_health_identity"],
        "live_enforcement":false,"credential_logged":false,"observations":rows});
    println!("{}", json!({"case":label,"stage":"completed",
        "held_health_ok":summary["held_health_ok"],"held_health_deadlines":summary["held_health_deadlines"],
        "held_connection_resets":summary["held_connection_resets"],
        "post_release_confirmed":summary["post_release_confirmed"]}));
    Ok(summary)
}

fn run_case(label: &'static str, eve: bool, lifecycle: bool) -> Result<Value> {
    let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let directory = std::env::temp_dir().join(format!("aegis-inert-control-{}-{unique}", std::process::id()));
    fs::create_dir(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    let cleanup = LabDirectory(directory.clone());
    let uid = fs::metadata(&directory)?.uid();
    let state = directory.join("state");
    runtime::initialize(&state)?;
    let rt = Runtime::open(&state, false, PathBuf::from("/nonexistent/aegis-inert-nft"))?;
    ensure!(!rt.is_live(), "reproducer must never run live");
    ensure!(rt.snapshot()?.policy.ai.mode != "autonomous", "synthetic policy must not enable autonomous inference");
    let credential = runtime::read_token(&state)?;
    let socket = directory.join("ipc/control.sock");
    let eve_file = directory.join("empty-eve.json");
    fs::write(&eve_file, b"")?;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let drive_rt = rt.clone();
    let drive_socket = socket.clone();
    let driver = thread::spawn(move || {
        let result = drive(drive_rt, drive_socket, credential, uid, label, lifecycle);
        let _ = stop_tx.send(());
        result
    });
    let executor = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
    executor.block_on(async {
        tokio::select! {
            result = control::serve(rt, socket, uid, if eve {Some(eve_file)} else {None}) => result,
            _ = stop_rx => Ok(())
        }
    })?;
    let mut result = driver.join().map_err(|_| anyhow::anyhow!("driver panicked"))??;
    drop(executor);
    drop(cleanup);
    result["temporary_state_removed"] = json!(!directory.exists());
    result["eve_background_enabled"] = json!(eve);
    result["lifecycle_style_probes"] = json!(lifecycle);
    Ok(result)
}

fn main() -> Result<()> {
    let output = std::env::args_os().nth(1).context("fresh output JSON required")?;
    let output = Path::new(&output);
    ensure!(!output.exists(), "reproducer never overwrites evidence");
    let mut cases = Vec::new();
    for (label, eve, lifecycle) in [("no-eve-health-only",false,false),
        ("eve-health-only",true,false), ("eve-lifecycle-probes",true,true)] {
        let row = run_case(label,eve,lifecycle)?;
        let case_output = output.parent().context("output parent missing")?.join(format!("CASE-{label}.json"));
        ensure!(!case_output.exists(), "case evidence already exists");
        fs::write(case_output, serde_json::to_vec_pretty(&row)?)?;
        cases.push(row);
    }
    let value=json!({"schema_version":1,"kind":"scratch-qualified-rlib-control-starvation-reproducer",
        "product_source_edited":false,"live_networking_or_appliance_state":false,
        "production_or_qa_credentials_read":false,"cases":cases});
    fs::write(output, serde_json::to_vec_pretty(&value)?)?;
    println!("{}",json!({"stage":"evidence_saved","output":output}));
    Ok(())
}
