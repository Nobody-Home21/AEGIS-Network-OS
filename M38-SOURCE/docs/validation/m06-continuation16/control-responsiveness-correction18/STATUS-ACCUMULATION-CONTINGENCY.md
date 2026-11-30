# Lifecycle Status accumulation: bounded contingency design

## Decision boundary

This is a read-only contingency against frozen source 18, manifest `2ee311975902052a2d4d99dc4cd82349cb6e369ccbac601e6725aa967e87ad81`. It is not a proposed expansion of the current correction. Implement a further change only if the candidate guest demonstrates accumulating Status work or the fresh native UTM gate demonstrates the first-confirmation admission race. No source was edited for this note.

The observed source 17 long diagnosis held the administrative mutex for about 170 seconds, saw all 33 Status and 33 Health probes exceed independent client deadlines, then completed one confirmation after release in 125 ms. That establishes the starvation and recovery behavior for that fixture. It did not reproduce the original connection reset. Source 18 must be measured separately: freeing the async workers may expose admission saturation that was previously obscured by scheduler starvation.

## Concrete source relationships

| Location | Existing contract and implication |
|---|---|
| `src/runtime.rs:592–615` | Administrative work holds `inner: std::sync::Mutex` through its operation. Native policy commit also retains that guard while enforcement completes. |
| `src/runtime.rs:1254–1285` | `Runtime::status` waits on that same mutex, refreshes transient sensor age, reads two bounded informational files on live appliances and constructs the status response. It makes no later Runtime call or recursive mutex acquisition. |
| `src/server.rs:284–287,54–68` | The authenticated status handler calls `Runtime::status`; its errors currently become `ApiError` responses with HTTP 422 and an error body. There is no existing Runtime-busy 503 mapping. |
| `src/control.rs:450–467,635–699` | Status has a 150-second server reply budget. Source 18 keeps the existing eight admission slots, with leases held through started blocking work and connection response handling. A started mutex waiter cannot be aborted by reply timeout. |
| `src/maintenance.rs:650–704` | Lifecycle measurement applies a 2-second outer deadline to authenticated Status, requires HTTP 200/version/mutation-state checks and matching policy revision, and treats any failure as no trustworthy status observation. |
| `appliance/buildroot/board/x86_64/overlay/usr/sbin/aegis-network-monitor:113–120` | The monitor starts a new lifecycle process every five loop ticks when the prior process has exited. This bounds process overlap, not abandoned server-side Status work. |

A long apply can therefore leave one mutation plus successive started Status waiters holding all eight leases. Reply expiration correctly does not recycle those slots while their physical work remains blocked. When the apply releases the mutex, there is no promised order among Status drainage, the mutation connection finishing its response, a new lifecycle probe and the first confirmation request.

## Smallest lifecycle-specific correction if demonstrated

Change the single mutex acquisition in `Runtime::status` to `try_lock`. Return a clear busy/unavailable error immediately on `TryLockError::WouldBlock`; keep the existing unavailable error for poisoning. If the lock is acquired, execute the unchanged status construction using that same guard.

This is a one-acquisition change to an observational path. It avoids creating a physical Runtime waiter for a status read that the lifecycle client will abandon. The request's existing lease is released only after the now-completed work and response handling finish. Mutations, confirmation checks, peer identity, credentials, admission count and all production timeouts remain unchanged.

Do not use a `try_snapshot` or lock-availability preflight followed by the current blocking `status()` call. Releasing the probe guard creates a race in which a new apply acquires the lock before the subsequent call. Do not return cached policy/health data as a successful current observation, and do not mark a busy lifecycle observation healthy.

The minimum compatible error path is the present HTTP 422 response from `ApiError`; lifecycle already treats it as unavailable. A dedicated 503 response could communicate temporary unavailability more precisely, but requires an explicit endpoint-level contract decision. Changing the status code for every `ApiError` would broaden this correction across unrelated routes and is unnecessary.

This leaves the current one-lock status body intact. Sensor `refresh` is transient arithmetic, not persistence. The status body does not call `snapshot` or re-enter Runtime; its live file reads remain bounded to 16 KiB regular files each. `AuthService::status` afterward checks credential-file presence without taking the Runtime mutex. This change addresses waiting on a long Runtime transaction; it does not assert that filesystem observation can never be slow.

## Health and recovery behavior

An immediate busy response should follow the same conservative branch as the existing client timeout. `maintenance::measure` records no usable Status, does not validate policy revision from stale data and does not credit management/state health. `tick` therefore cannot confirm a pending restore on that observation. No polling retry, fake successful status or early boot confirmation is needed.

The next ordinary lifecycle invocation can obtain a fresh status after the transaction finishes. Its existing cadence remains unchanged. This is preferable to retaining abandoned read requests until the long operation ends; it is not permission to cancel an admitted mutation or release a running worker's lease.

## Regression needed for a later change

A focused host case should hold `Runtime::administrative` on an independently controlled thread, call Status and require an explicit busy error before releasing that holder. It should then release/join the holder and require a fresh successful status. The timeout is a failure watchdog; the behavior under test is immediate refusal without waiting for the held mutex.

The real transport case should attempt more than eight sequential authenticated Status observations while that same lock stays held, require bounded explicit busy replies and then obtain exact-PID Health before releasing the lock. More than eight total attempts exposes a leaked admission lease. After release, require a fresh status with the actual revision, one valid confirmation and recovery Health. Use an independent probe driver, release/join before evaluating any expected failure, and retain a bounded holder watchdog. Keep the real native UTM gate with lifecycle cadence as the final acceptance check.

Source 18's newly added `administrative_lock_does_not_starve_control_health` test currently requires exactly two Status client timeouts as its setup. A later nonblocking Status contract must deliberately update that expectation to the specific busy response while retaining the held-lock Health and one-shot post-release confirmation assertions. Merely accepting either timeouts or arbitrary errors would weaken the new contract. The five preexisting native control cases and the host permit-lifetime regressions should remain intact.

## Limits outside this narrow contingency

The UI refresh in `web/app.js:31–32,520` sends eight endpoint requests together, including snapshot, network, qualification and services reads that can also consult Runtime. A Status-only change removes the known lifecycle source of repeated waiters; it does not promise that every other concurrent read can never occupy the gate. Keep that as a distinct observation if the candidate native/UI workload exposes it. Do not change the global blocking semantics of `Runtime::snapshot` or all mutation-related callers without a separate demonstrated need and contract review.

No current source 18 test pass, native recovery result or proof of overload immunity is implied by this note.
