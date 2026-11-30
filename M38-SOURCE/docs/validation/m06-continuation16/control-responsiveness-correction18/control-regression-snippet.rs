// Append to the external draft control.rs after its production definitions.
// No socket, guest, product mutation, or canonical-source edit is required.
#[cfg(test)]
mod admitted_blocking_regression_tests {
    use super::admitted_blocking;
    use anyhow::{Context, Result};
    use std::{
        future::Future,
        sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc, Arc,
        },
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::{oneshot, OwnedSemaphorePermit, Semaphore},
    };

    const OBSERVATION_BOUND: Duration = Duration::from_secs(4);
    const STARTED_REPLY_DEADLINE: Duration = Duration::from_secs(2);
    const BLOCKING_WATCHDOG: Duration = Duration::from_secs(10);

    fn admission() -> (Arc<Semaphore>, Arc<OwnedSemaphorePermit>) {
        let gate = Arc::new(Semaphore::new(1));
        let lease = Arc::new(gate.clone().try_acquire_owned().unwrap());
        (gate, lease)
    }

    async fn wait_for_release(gate: &Arc<Semaphore>) {
        tokio::time::timeout(OBSERVATION_BOUND, async {
            while gate.available_permits() != 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("physical work did not release its sole admission permit");
    }

    // The explicit timeout and channel disconnection both release the blocking
    // worker if an assertion fails before the normal release signal. The sender
    // remains in the test task, so unwinding also disconnects the receiver.
    fn nested_blocking_work(
        started: oneshot::Sender<()>,
        release: mpsc::Receiver<()>,
        finished: oneshot::Sender<()>,
    ) -> impl Future<Output = Result<u8>> + Send + 'static {
        async move {
            tokio::task::spawn_blocking(move || -> Result<u8> {
                let _ = started.send(());
                release
                    .recv_timeout(BLOCKING_WATCHDOG)
                    .context("test blocking worker was not released before its watchdog")?;
                let _ = finished.send(());
                Ok(41)
            })
            .await
            .context("nested blocking worker failed")?
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn admitted_dispatch_supports_current_thread_timers_and_nested_blocking() {
        let (gate, connection_lease) = admission();
        let value = admitted_blocking(OBSERVATION_BOUND, connection_lease.clone(), async {
            // The active current-thread runtime must drive this timer while
            // Handle::block_on polls this future on the blocking thread.
            tokio::time::sleep(Duration::from_millis(10)).await;
            let nested = tokio::task::spawn_blocking(|| 40_u8)
                .await
                .context("nested compatibility worker failed")?;
            tokio::task::yield_now().await;
            Ok(nested + 2)
        })
        .await
        .expect("admitted dispatch must work on an active current-thread runtime");
        assert_eq!(value, 42);
        assert_eq!(gate.available_permits(), 0);
        drop(connection_lease);
        wait_for_release(&gate).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn reply_timeout_keeps_admission_until_started_nested_work_finishes() {
        let (gate, connection_lease) = admission();
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (finished_tx, finished_rx) = oneshot::channel();
        let waiter = tokio::spawn(admitted_blocking(
            STARTED_REPLY_DEADLINE,
            connection_lease.clone(),
            nested_blocking_work(started_tx, release_rx, finished_tx),
        ));

        tokio::time::timeout(OBSERVATION_BOUND, started_rx)
            .await
            .expect("nested physical work never started")
            .expect("started signal disappeared");
        let result = tokio::time::timeout(OBSERVATION_BOUND, waiter)
            .await
            .expect("the response deadline did not expire")
            .expect("response waiter panicked");
        assert!(result.is_err(), "held work must outlive its reply deadline");

        // The connection has finished reporting its timeout. Only the worker's
        // lease may keep this request admitted now, including its nested job.
        drop(connection_lease);
        assert_eq!(
            gate.available_permits(),
            0,
            "timing out a reply released a slot while nested work was still running"
        );
        assert!(gate.clone().try_acquire_owned().is_err());

        release_tx
            .send(())
            .expect("nested work ended before release");
        tokio::time::timeout(OBSERVATION_BOUND, finished_rx)
            .await
            .expect("released nested work did not finish")
            .expect("finished signal disappeared");
        wait_for_release(&gate).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn abandoning_the_waiter_keeps_admission_for_started_nested_work() {
        let (gate, connection_lease) = admission();
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (finished_tx, finished_rx) = oneshot::channel();
        let waiter = tokio::spawn(admitted_blocking(
            OBSERVATION_BOUND,
            connection_lease.clone(),
            nested_blocking_work(started_tx, release_rx, finished_tx),
        ));

        tokio::time::timeout(OBSERVATION_BOUND, started_rx)
            .await
            .expect("nested physical work never started")
            .expect("started signal disappeared");
        waiter.abort();
        let cancellation = tokio::time::timeout(OBSERVATION_BOUND, waiter)
            .await
            .expect("response waiter did not cancel")
            .expect_err("aborted response waiter unexpectedly returned normally");
        assert!(cancellation.is_cancelled());
        drop(connection_lease);
        assert_eq!(
            gate.available_permits(),
            0,
            "abandoning the response waiter released running physical work"
        );

        release_tx
            .send(())
            .expect("nested work ended before release");
        tokio::time::timeout(OBSERVATION_BOUND, finished_rx)
            .await
            .expect("released nested work did not finish")
            .expect("finished signal disappeared");
        wait_for_release(&gate).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_completed_dispatch_retains_connection_admission_during_response_io() {
        let (gate, connection_lease) = admission();
        // A tiny in-memory transport makes write_all genuinely backpressured
        // without requiring AF_UNIX support or a guest. This tests the caller's
        // lease contract; the real transport regression remains a separate gate.
        let (mut writer, mut reader) = tokio::io::duplex(16);
        let (dispatch_done_tx, dispatch_done_rx) = oneshot::channel();
        let connection = tokio::spawn(async move {
            let body = admitted_blocking(OBSERVATION_BOUND, connection_lease.clone(), async {
                Ok(vec![0x5a_u8; 4096])
            })
            .await?;
            let _ = dispatch_done_tx.send(());
            tokio::time::timeout(OBSERVATION_BOUND, writer.write_all(&body))
                .await
                .context("test response writer timed out")??;
            writer
                .shutdown()
                .await
                .context("response shutdown failed")?;
            drop(connection_lease);
            Ok::<(), anyhow::Error>(())
        });

        tokio::time::timeout(OBSERVATION_BOUND, dispatch_done_rx)
            .await
            .expect("dispatch did not complete")
            .expect("dispatch completion signal disappeared");
        let mut prefix = [0_u8; 16];
        tokio::time::timeout(OBSERVATION_BOUND, reader.read_exact(&mut prefix))
            .await
            .expect("response writer did not fill the transport")
            .expect("response prefix read failed");
        assert_eq!(prefix, [0x5a_u8; 16]);
        assert!(
            !connection.is_finished(),
            "4096-byte response unexpectedly fit in an unread 16-byte transport"
        );
        assert_eq!(
            gate.available_permits(),
            0,
            "successful dispatch released connection capacity before response completion"
        );

        let mut remainder = Vec::new();
        tokio::time::timeout(OBSERVATION_BOUND, reader.read_to_end(&mut remainder))
            .await
            .expect("response did not drain")
            .expect("response drain failed");
        assert_eq!(remainder, vec![0x5a_u8; 4096 - 16]);
        tokio::time::timeout(OBSERVATION_BOUND, connection)
            .await
            .expect("connection did not complete")
            .expect("connection task panicked")
            .expect("connection response failed");
        wait_for_release(&gate).await;
    }

    #[test]
    fn queued_dispatch_times_out_without_executing_after_the_pool_is_released() {
        // This deliberately one-thread blocking pool is only for the queued-job
        // case. A running blocker proves admitted_blocking cannot start its job
        // before its deadline. Do not use this pool size for nested-job tests.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let (occupied_tx, occupied_rx) = oneshot::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let occupied = tokio::task::spawn_blocking(move || -> Result<()> {
                let _ = occupied_tx.send(());
                release_rx
                    .recv_timeout(BLOCKING_WATCHDOG)
                    .context("blocking-pool test occupant was not released")?;
                Ok(())
            });
            tokio::time::timeout(OBSERVATION_BOUND, occupied_rx)
                .await
                .expect("blocking pool was not occupied")
                .expect("occupancy signal disappeared");

            let (gate, connection_lease) = admission();
            let executed = Arc::new(AtomicUsize::new(0));
            let worker_executed = executed.clone();
            let result = admitted_blocking(
                Duration::from_millis(50),
                connection_lease.clone(),
                async move {
                    worker_executed.fetch_add(1, Ordering::SeqCst);
                    Ok(7_u8)
                },
            )
            .await;
            assert!(result.is_err(), "queued dispatch missed its reply deadline");
            assert_eq!(executed.load(Ordering::SeqCst), 0);
            drop(connection_lease);

            release_tx
                .send(())
                .expect("pool occupant ended before release");
            tokio::time::timeout(OBSERVATION_BOUND, occupied)
                .await
                .expect("pool occupant did not finish")
                .expect("pool occupant panicked")
                .expect("pool occupant failed");
            // A cancelled queued task may release its captures only when the
            // pool dequeues it. Observe that cleanup before checking execution.
            wait_for_release(&gate).await;
            assert_eq!(
                executed.load(Ordering::SeqCst),
                0,
                "an expired, never-started dispatch executed after capacity returned"
            );
        });
    }
}
