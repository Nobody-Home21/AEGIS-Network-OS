# Control responsiveness correction draft — source 17

## Status and scope

This is an external, uncompiled review draft against qualification 17. Canonical source is unchanged. `STATIC-CHECKS.json` binds all 345 unchanged frozen inputs, the exact three baseline copies, the candidate bytes and the patch. `CONTROL-FIX18.patch` applies cleanly to source 17 with `git apply --check`. Rustfmt accepted all three Rust files and its format check passed. Neither check establishes type correctness, executable behavior, or native acceptance.

The patch changes only `src/control.rs`, `src/server.rs` and `src/assessment.rs`. It adds five host unit tests inside the existing control module. The separately authored native transport regression is pending and is not included in this patch or its zero native-registration delta.

Baseline source manifest: `0ecb3b335298aa91eea57058d3e356a17d7b1103692f1faa86028b8f79e53ee9`.

Baseline controller: `5b8d4b2f9fa260aaa5370ebd6ede296154dd7b206a0c2982068264a913cc6dd6`.

## Request boundary

`admitted_blocking` captures the active Tokio runtime handle, starts one blocking closure and runs the complete existing `dispatch` future there. This includes synchronous Runtime locking before and after route awaits. Existing route-local blocking jobs remain awaited inside the outer job. The shared runtime still drives I/O and timers; the closure never calls `Handle::block_on` from an async worker thread.

The existing single semaphore permit becomes one `Arc<OwnedSemaphorePermit>`, with one owner for the connection and one for the dispatch closure. The semaphore still contains eight permits. Connection ownership covers request framing and response writing; worker ownership survives caller loss, deadline expiry and any nested blocking job awaited by dispatch. No additional slot is created by cloning the Arc.

The reply timeout surrounds the mutable join handle. On expiry, `abort()` can prevent a still-queued closure from starting. Tokio does not cancel a started blocking closure; it may finish an already-admitted mutation after the caller receives a timeout. Its lease remains held until actual completion. This patch does not promise rollback on timeout, retry mutations, or cancel work merely because the peer disconnects. Dropping the helper future also does not explicitly abort a never-started closure; the real connection task is not independently cancelled when its peer disconnects.

Peer UID checks, inference-worker exclusion, protocol/authentication checks, request and response limits, frame deadlines, operation deadlines and response errors retain their existing contracts. The connection owns framing and writes asynchronously; it does not move unbounded socket reads into the blocking pool.

## Maintenance and inference workers

The EVE loop moves its same `EveTail` through one blocking job per timer iteration and awaits completion before the next iteration. The complete existing poll/ingest/loss-count/telemetry block is unchanged except indentation. The returned reader retains offsets, health and partial-read state. A failed join terminates that loop with an explicit error, rather than continuing with a fresh reader or duplicated state.

The autonomous loop moves the complete snapshot/eligibility/provider-selection/analysis iteration into one awaited blocking job. `run_analysis` is unchanged. Its existing inference gate, credential generation checks, provider bounds and post-response Runtime bookkeeping therefore execute off the async workers without creating a backlog of autonomous jobs.

The assessment provider task remains detached and still owns the same shared inference permit for its lifetime. Its complete previous body is unchanged except indentation, including the overall run deadline, cancel/deadline/provider select, credential-generation checks, per-case budgeting, result validation and durable terminal update. The wrapper now executes that body through a captured runtime handle on a blocking worker. No new provider jobs or live actions are authorized.

## Focused host tests

Five tests are present, but have not yet been compiled or executed:

1. A current-thread runtime drives a timer and nested blocking work while the admitted closure uses its captured handle.
2. A reply deadline expires while a started nested operation is held; dropping the connection lease cannot release admission until that operation finishes.
3. Aborting the caller's waiter and dropping its lease still cannot release a started nested operation's admission.
4. Dispatch finishes but a real 4,096-byte duplex response is backpressured by a 16-byte transport; the connection must retain its permit until the response drains.
5. A deliberately occupied one-thread blocking pool guarantees a new closure stays queued through its deadline; after capacity returns, its future must never execute.

The one-thread blocking pool exists only inside the queued-work regression. Production blocking-pool configuration is unchanged. Other tests allow nested blocking work and use bounded observations, watchdogs and channel destruction to release parked workers on assertion failure.

These add five ordinary unit-test registrations to the existing target and no Cargo target. If all prior registrations remain, the expected ordinary source pass count moves from 664 to 669; only the next source gate can establish actual counts. The pending separately authored native regression would add one ignored registration if accepted. No existing native assertion is removed by this three-file patch.

## Remaining limits and required acceptance

Blocking isolation does not increase admission capacity. Eight started Runtime waiters may still fill all eight slots; Health or confirmation can then be rejected at admission. The baseline short guest reproduction established async-worker unresponsiveness during the held Runtime transaction and recovery afterward, but did not reproduce the original native connection reset. That original reset's exact saturation mechanism remains under diagnosis. The correction must not be reported as fixing every overload condition before the corresponding source, transport and native UTM gates pass.

Captured-handle execution requires an active runtime driving timers and I/O. The current-thread unit test checks that supported usage. Runtime shutdown still waits for started blocking jobs, consistent with Tokio's API. Existing synchronous Runtime or filesystem calls are not made internally cancellable; a cancellation request is observed at the original async checkpoints.

After parent review and release of the source-17 freeze, acceptance requires a fresh complete qualification, exact registration review, the five new host tests, the independently authored real transport test, fresh controller-bound UI/Python gates and rebuilt source-bound engineering/native media. The failed native evidence and prior source/image receipts remain historical evidence; this patch does not rewrite them.
