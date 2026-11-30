// Append-only native regression for tests/control_boundary.rs.
// Existing helpers/imports and every prior test remain unchanged.
#[test]
#[ignore = "requires AF_UNIX support; run in the isolated native control boundary gate"]
fn administrative_lock_does_not_starve_control_health() -> anyhow::Result<()> {
    use anyhow::{ensure, Context};
    use std::{sync::mpsc, thread, time::{Duration, Instant}};

    let directory = tempfile::tempdir()?;
    let state = directory.path().join("state");
    runtime::initialize(&state)?;
    let runtime = Runtime::open(&state, false, "/nonexistent/aegis-inert-nft".into())?;
    ensure!(!runtime.is_live(), "transport regression must use disposable lab state");
    ensure!(runtime.snapshot()?.policy.ai.mode != "autonomous", "no inference is permitted in this fixture");
    let token = runtime::read_token(&state)?;
    let socket = directory.path().join("ipc/control.sock");
    let eve = directory.path().join("empty-eve.json");
    std::fs::write(&eve, b"")?;
    let uid = unsafe { libc::geteuid() };
    let expected_pid = std::process::id();
    let (stop_sender, stop_receiver) = tokio::sync::oneshot::channel();
    let driver_runtime = runtime.clone();
    let driver_socket = socket.clone();
    let driver = thread::spawn(move || -> anyhow::Result<Value> {
        let result = (|| -> anyhow::Result<Value> {
            // Probe deadlines must run independently of the two server workers;
            // otherwise a starved server could also prevent its test timeout.
            let probe_runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all().build()?;
            let client = control::Client { socket: driver_socket, expected_uid: uid };
            let startup = Instant::now();
            while !client.socket.exists() && startup.elapsed() < Duration::from_secs(5) {
                thread::sleep(Duration::from_millis(20));
            }
            ensure!(client.socket.exists(), "disposable control listener did not bind");
            let baseline = probe_runtime.block_on(async {
                tokio::time::timeout(Duration::from_secs(3), client.request_from_pid(
                    request(Operation::Health, "", json!({})), expected_pid)).await
                    .context("baseline exact-PID health timed out")?
            })?;
            ensure!(baseline.status == 200 && baseline.body["service"] == "aegis",
                "baseline exact-PID health was not established");

            let (held_sender, held_receiver) = mpsc::channel();
            let (release_sender, release_receiver) = mpsc::channel();
            let holding_runtime = driver_runtime.clone();
            let holder = thread::spawn(move || holding_runtime.administrative(
                "native_control_responsiveness_probe", || {
                    held_sender.send(()).context("holder acknowledgement failed")?;
                    release_receiver.recv_timeout(Duration::from_secs(20))
                        .context("independent administrative holder watchdog expired")?;
                    Ok(())
                }));
            held_receiver.recv_timeout(Duration::from_secs(3))
                .context("administrative lock was not acquired")?;

            // Only two requests may remain outstanding. The health probe uses a
            // third slot, deliberately below the unchanged eight-slot capacity.
            let mut cancelled_status_probes = 0;
            for _ in 0..2 {
                let observation = probe_runtime.block_on(async {
                    tokio::time::timeout(Duration::from_millis(100),
                        client.request(request(Operation::Status, &token, json!({})))).await
                });
                if observation.is_err() { cancelled_status_probes += 1; }
            }
            // Cross both actual background intervals: EVE 2s and autonomy 5s.
            // This wait is on the independent OS thread, never a server worker.
            thread::sleep(Duration::from_secs(6));
            let started = Instant::now();
            let held_health = probe_runtime.block_on(async {
                tokio::time::timeout(Duration::from_secs(2), client.request_from_pid(
                    request(Operation::Health, "", json!({})), expected_pid)).await
                    .context("control health stalled behind an administrative state lock")?
            });
            let health_elapsed_ms = started.elapsed().as_millis();
            // Release and join before evaluating the expected old-source failure.
            // Dropping the sender on an earlier error also releases the holder.
            let _ = release_sender.send(());
            holder.join().map_err(|_| anyhow::anyhow!("administrative holder panicked"))??;

            let snapshot = driver_runtime.snapshot()?;
            let revision = snapshot.policy.revision;
            let staged = driver_runtime.replace_policy(snapshot.policy, revision)?;
            let commit = staged["commit_id"].as_str().context("lab policy has no confirmation identity")?;
            let confirmed = probe_runtime.block_on(async {
                tokio::time::timeout(Duration::from_secs(3), client.request(
                    request(Operation::ConfirmPolicy, &token, json!({"id":commit})))).await
                    .context("one-shot lab policy confirmation timed out")?
            })?;
            ensure!(confirmed.status == 200 && confirmed.body["confirmed"] == true,
                "the single lab policy confirmation did not succeed after release");
            let recovered = probe_runtime.block_on(async {
                tokio::time::timeout(Duration::from_secs(3), client.request_from_pid(
                    request(Operation::Health, "", json!({})), expected_pid)).await
                    .context("post-release exact-PID health timed out")?
            })?;
            ensure!(recovered.status == 200 && recovered.body["service"] == "aegis"
                    && recovered.body["status"] == "running"
                    && recovered.body["version"] == aegis::VERSION,
                "post-release exact-PID health identity differs");
            let responsive = held_health.as_ref().is_ok_and(|response| response.status == 200
                && response.body["service"] == "aegis" && response.body["status"] == "running"
                && response.body["version"] == aegis::VERSION);
            Ok(json!({"held_health_responsive":responsive,"held_health_elapsed_ms":health_elapsed_ms,
                "cancelled_status_probes":cancelled_status_probes,"maximum_lock_held_probe_connections":3,
                "server_async_workers":2,"server_connection_slots":8,"eve_background_enabled":true,
                "policy_confirmation_attempts":1,"confirmed_after_release":true,
                "exact_pid_health_after_release":true,"live_enforcement":false,
                "credentials_or_policy_confirmation_id_logged":false}))
        })();
        let _ = stop_sender.send(());
        result
    });
    let server_runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2).enable_all().build()?;
    let served = server_runtime.block_on(async {
        tokio::select! {
            result = control::serve(runtime, socket, uid, Some(eve)) => result,
            _ = stop_receiver => Ok(())
        }
    });
    let observed = driver.join().map_err(|_| anyhow::anyhow!("independent transport probe panicked"))?;
    drop(server_runtime);
    served?;
    let observed = observed?;
    println!("AEGIS_CONTROL_RESPONSIVENESS {}", observed);
    ensure!(observed["cancelled_status_probes"] == 2,
        "both deliberately cancelled status probes must hold the administrative boundary");
    ensure!(observed["held_health_responsive"] == true,
        "authenticated transport could not answer exact-PID health while policy administration held its lock");
    Ok(())
}
