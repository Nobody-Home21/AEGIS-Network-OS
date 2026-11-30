# Source17 control responsiveness diagnosis

## Result and scope

The completed source17 experiments reproduced loss of control-transport responsiveness while a lab Runtime administrative operation held the shared mutex. The 170-second experiment crossed the unchanged 150-second Status server deadline. Neither experiment reproduced the original native UTM `ConfirmPolicy` connection reset: every single valid confirmation sent after release succeeded, and no lab connection reset was recorded. The experiments did not measure server admission-slot occupancy.

These are diagnosis results, not additional registered qualification cases or a product-runtime PASS. Both used the unchanged, qualified source17 library inside an unchanged engineering12 disposable guest. Their lab Runtime instances had `apply=false`, fresh synthetic state and credentials, independent local sockets, and a fresh child network namespace. They did not change the appliance's product state, use production credentials, contact an AI provider, or read the private QA signing key.

This directory is an additive copy of already completed evidence. It preserves the initial compilation refusal, host socket refusal, successful builds, media readbacks, complete guest logs and observations, and final source17 unchanged receipt. The source18 candidate replay was subsequently stopped before any candidate library copy, reproducer compilation, media creation, guest launch, or probe execution by this agent. No alternative candidate execution was attempted.

## Original appliance failure

The engineering12 native UTM supervisor gate failed at the first `product_confirm`, with `Connection reset by peer (os error 104)`, after the preceding SetUtm operation spent approximately 181 seconds starting the full CVD stack. The preserved native run recorded 3,628,229 loaded signatures, an eventual Squid listener, a live controller/supervisor/web process set, and a successful exact-PID actuator readiness check. The pending policy confirmation deadline was established after enforcement readiness, so these facts do not demonstrate an expired confirmation deadline.

This occurred before the earlier historical initial-proxy-fetch assertion. The source17 failure therefore cannot be used as evidence that the previous proxy-fetch failure was fixed or re-exercised.

The original report and guest log remain at their original paths. Their exact identities are recorded in [EXTERNAL-INPUTS.json](EXTERNAL-INPUTS.json):

- `/workspace/scratch/b970c68c70bb/engineering12-native/utm-supervisor.json`
- `/workspace/scratch/b970c68c70bb/engineering12-native/utm-supervisor.guest.log`

The lab results do not replace or downgrade that native failure.

## Source17 findings

The source files under [frozen-source17](frozen-source17) were extracted from the verified source17 snapshot, not copied from the subsequently corrected working tree. Every selected member's bytes, SHA256 and mode were compared with `qualification17/frozen-inputs.json`. The complete source archive remains separately bound in `EXTERNAL-INPUTS.json`.

| Source17 path | Relevant behavior |
| --- | --- |
| `src/main.rs`, lines 465–470 | The product Tokio runtime has exactly two async worker threads. |
| `src/server.rs`, lines 413–424 | SetUtm already moves `Runtime::replace_policy` into `spawn_blocking`. |
| `src/runtime.rs`, lines 1807–1857 and 1350–1415 | Policy replacement retains the shared synchronous Runtime mutex through enforcement startup. The pending confirmation deadline is assigned after readiness. |
| `src/server.rs`, lines 1460–1494 | The EVE background loop performs synchronous telemetry work directly on an async worker on its two-second cadence. That work needs the same Runtime mutex. |
| `src/server.rs`, lines 1552–1567 | The autonomy background loop takes a synchronous snapshot on an async worker every five seconds, including when autonomous inference is disabled. |
| `src/server.rs`, lines 284–288; `src/runtime.rs`, line 1254 onward | Status also enters synchronous Runtime state access. |
| `src/control.rs`, lines 449–467 and 631–669 | Health's operation budget is two seconds, SetUtm's is 600 seconds, and Status/ConfirmPolicy use 150 seconds. The server has eight admission slots; rejection at a full gate drops the accepted stream. |
| `src/maintenance.rs`, lines 650–680 | Lifecycle measurement makes a Status request with a two-second client deadline, followed by a pinned HTTPS Health request. Client cancellation does not itself cancel physical server work. |
| `appliance/buildroot/board/x86_64/overlay/usr/sbin/aegis-network-monitor`, lines 113–119 | The monitor schedules lifecycle ticks every five ticks once the prior tick has finished. |
| `appliance/buildroot/board/x86_64/overlay/usr/sbin/aegis-supervise` | The supervisor supplies the EVE input. After initial readiness it monitors process liveness; it does not continually run the actuator-readiness probe. |
| `tests/native_utm.rs`, lines 1445–1498 and 1632–1638 | Each product call opens a fresh control connection; the native test sends its first confirmation immediately after SetUtm returns. |

Direct synchronous mutex waits can prevent async worker tasks, timers and socket I/O from making progress during the cold load. The lab observations below confirm transport starvation in this configuration. Dropping a stream when the eight-slot gate is full could explain a connection reset, but the original run did not capture admission occupancy and neither baseline lab run produced a reset. The exact original reset cause therefore remains unproven.

## Twelve-second baseline

The short driver ran three independent cases with exactly two server async workers, a separate current-thread probe runtime, a 12-second administrative mutex hold, 200 ms client probe deadlines and 500 ms cadence. A valid lab policy was staged after release, followed by one authenticated confirmation and an exact-PID Health check.

| Case | Health responses while held | Health client deadlines while held | First failed Health started | Confirmation after release | Exact-PID Health after release |
| --- | ---: | ---: | ---: | --- | --- |
| No EVE; Health probes | 10 | 13 | 5,015 ms | HTTP 200, confirmed, 33 ms | HTTP 200, 2 ms |
| EVE; Health probes | 4 | 19 | 2,004 ms | HTTP 200, confirmed, 24 ms | HTTP 200, 4 ms |
| EVE; lifecycle-style Status/Health probes | 0 | 23 | 202 ms | HTTP 200, confirmed, 80 ms | HTTP 200, 2 ms |

All three cases recorded zero connection resets and zero held Health transport errors. The no-EVE case still lost responsiveness when the five-second background work became eligible. Scheduler placement and the exact number of simultaneously blocked worker threads were not instrumented, so the evidence should not be narrowed to an asserted two-worker occupancy trace.

The third short case also attempted one unmatched confirmation during the hold; it reached the 200 ms client deadline. It was not retried. The long profile removed that held confirmation and retained only the first valid post-release confirmation.

Evidence:

- [Short driver source](short/build/reproduce.rs)
- [Short summary](short/guest/SUMMARY.json)
- [Complete short observations](short/guest/REPRODUCTION-READBACK.json)
- [Short guest log](short/guest/diagnosis.guest.log)
- [Short runner result](short/guest/RESULT.json)

## 170-second baseline

The separately built long driver used only the EVE plus lifecycle-style case. The independent mutex-holder watchdog was 210 seconds; the guest process watchdog was 450 seconds. Status and Health each had a two-second outer client deadline and a five-second cycle. The real server's eight slots and 150-second Status budget were unchanged. The final valid confirmation used the existing 155-second client response allowance and was attempted once.

The hold ended at 170,012 ms. All 33 Status probes and all 33 Health probes reached their client deadlines. No Status or Health probe succeeded while the hold was active, and no connection reset or other transport error was recorded. The first valid confirmation started at 170,080 ms and succeeded with `confirmed=true` in 125 ms. Exact-PID Health then succeeded in 12 ms. Temporary lab state was removed.

These results establish that crossing the Status execution budget did not reproduce the original reset in this experiment. They do not establish that the eight-slot gate cannot fill once the async worker starvation is corrected.

Evidence:

- [Long driver source](long/build/reproduce.rs) and [exact change from the short driver](long/build/driver-from-short.diff)
- [Long summary](long/guest/SUMMARY.json)
- [Complete long observations](long/guest/REPRODUCTION-READBACK.json)
- [Long guest log](long/guest/diagnosis.guest.log)
- [Long runner result](long/guest/RESULT.json)

## Reproducibility and unchanged-input checks

The original build first refused a panic-strategy mismatch; the successful direct-rustc invocation matched the qualified release profile's `panic=abort`. Both attempts and their exact command arguments remain under `short/build`. Host execution then refused AF_UNIX socket creation with EPERM. That refusal is preserved and was not bypassed. The two later disposable guest runs were explicitly authorized and used the existing unchanged fixture builder and guest harness.

Each guest used the previously observed engineering12 boot profile: two restricted QEMU user-mode NICs without host forwarding. The lab process itself ran in a fresh guest network namespace with a clean environment and no live Runtime application. Each diagnosis ISO contained exactly seven public files, with every file's bytes, SHA256 and mode checked after ISO extraction. The guest wrapper checked its executable, the booted controller and root digest before running.

Each runner compared 1,041 bound inputs before and after execution. This included all 345 frozen source inputs, source results, controller, appliance image, diagnostic media, driver, wrappers, fixture helpers and host execution dependencies. Both runners reported unchanged inputs. A final full source17 guard was rerun after both guests and before the canonical correction; it confirmed all 345 inputs, all 40 targets and the original 664 passed / 0 failed / 20 ignored source result.

| Binding | SHA256 |
| --- | --- |
| Source17 frozen manifest | `0ecb3b335298aa91eea57058d3e356a17d7b1103692f1faa86028b8f79e53ee9` |
| Source17 results | `4ded6280a18c83a61adcf9f5bc9f8ae4ed2c0b932279903c63115acde66e52f7` |
| Source17 frozen archive | `bf4f6ca46cddbb47671f006078529b7a969de8801c4b5e1b2244810275880876` |
| Qualified controller | `5b8d4b2f9fa260aaa5370ebd6ede296154dd7b206a0c2982068264a913cc6dd6` |
| Engineering12 image manifest | `0efa3a363ea947534d6b6a2cc2821d9cb6d99e6f221216782a9d77eb51afeacf` |
| Engineering12 appliance ISO | `d9b36d9bad145d00bb92fbfd66b89f79303a9fa15802b5c57f9708a49cf61056` |
| Short diagnostic ELF | `d1514258aa9ec6f915952dd1e3e54d191f670ba1be5c5005c9015318c68c3df3` |
| Short diagnostic ISO | `488abdfeb729dabc9f23cf7054263b0a243d335be6012ed43277050ef6445efd` |
| Long diagnostic ELF | `e67592b13349b28cd93ce59d6271661c3bd2fa6e76b5212a7e76431f241e18c5` |
| Long diagnostic ISO | `3607c9b136dfe9c285f7090c9b3073b946496b85540e2a0cd7883ed0deaba28a` |
| Final source17 unchanged receipt | `baa183e9769b8da94b13ba9e90c000d3de15007caa5220ec62c6feffc2b7ab41` |

The bulky standalone ELF and ISO files are retained at the exact paths in `EXTERNAL-INPUTS.json`; their paths and hashes were sent to the parent for the separate durable public input bundle. No durable upload confirmation is inferred by this directory. All unique driver and wrapper text is included here. Historical commands retain the absolute paths that were actually executed; the runner scripts are evidence, not an instruction to bypass current source bindings or restart a stopped diagnosis.

## Correction and handoff boundary

After the baseline evidence was complete, the parent applied the independently reviewed product correction and separately reviewed formatted native regression. The product correction isolates complete control dispatch and background EVE/autonomy work from async workers, retains the eight-slot limit for physical work and response lifetime, and bounds abandoned or expired queued dispatch. The native regression appends one bounded responsiveness case while retaining the original five native selectors and assertions. These changes are tracked in the parent's `control-fix18` transition evidence and source18 freeze, not rewritten into the source17 history here.

At this handoff, source18 qualification was still pending. The extended candidate replay was stopped after the parent reported a safety-review rejection. This agent had only read the new frozen manifest and build artifact log; it had not copied candidate libraries, compiled a new reproducer, made candidate media or launched a candidate process. The read-only process inventory found no diagnosis guest, reproducer or diagnosis runner active. [HANDOFF.json](HANDOFF.json) records that boundary and a fresh unchanged readback of all 345 current source18 inputs after preservation.

The parent will continue with the reviewed bounded regression and ordinary appliance acceptance gates. No claim that the original UTM reset is fixed is made by this diagnosis archive.
