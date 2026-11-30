# Source18 preservation check

The preliminary check passed: all **5,019 original checkpoint15 files remain present**. **5,006** retain their exact contents, byte count and permissions; **13** have explicitly reviewed intentional content changes. No original file mode changed, no path is missing, and no input changed during the two-pass inspection. All **345 frozen source18 inputs** retain their recorded contents, byte counts, permissions and nanosecond modification timestamps.

This does **not** claim completed source18 qualification. The receipt records `source18_qualified: false` and source18 matrix `NOT_CHECKED`. The repository binary remains the exact already-qualified source17 controller, whose qualification receipts and binary were independently reverified.

## Explicit original-path change set

- `appliance/validation/control-boundary-native-selftest.sh`: Retain the five prior native selectors and append the sixth responsiveness selector.
- `bin/aegis`: Retain the exact qualified source17 controller during preliminary review; complete mode requires the exact qualified source18 controller.
- `docs/AEGIS-FEATURE-SERVICE-PROTOCOL-AUDIT.md`: Extend and correct the audit while preserving the original report in checkpoint15.
- `src/assessment.rs`: Run the complete detached provider assessment away from async workers while preserving its inference permit and cancellation/deadline logic.
- `src/backup.rs`: Reject backup/export/restore reference-capacity overcommit before persistent changes.
- `src/control.rs`: Run full dispatch away from async workers while retaining one shared admission lease through physical work and response I/O.
- `src/provider_credentials.rs`: Reserve the union of configured and historical credential references before mutation.
- `src/server.rs`: Run whole EVE and autonomous maintenance iterations away from async workers without overlapping iterations.
- `tests/browser-smoke-dom.cjs`: Wait for the rendered Rules revision following rollback before the next test mutation.
- `tests/control_boundary.rs`: Append an actual-transport responsiveness regression with bounded below-capacity outstanding requests and one post-release confirmation.
- `tests/provider_credentials.rs`: Regression coverage for credential reference capacity and authenticated restore.
- `tests/security-m06-dom.cjs`: Preserve the security workflow tests and add fourteen scoped service-status rendering assertions.
- `web/security-ui.js`: Retain disabled virtual-service rows and distinguish intent from native observations and inconsistencies.

The five new paths are separately listed in `review-preliminary/INTENTIONAL-CHANGE-ALLOWLIST.json`; their contents also match reviewed commit `e508f0ad56e7257948f299805af44c08857e1402`. The exact source17-to-source18 path change set is enforced. There is no wildcard or runtime allowlist override.

## Evidence

- `review-preliminary/ORIGINAL-FILE-COMPARISON.json`: full 5,019-path comparison with original/current SHA-256, size and mode.
- `review-preliminary/FROZEN-SOURCE-READBACK.json`: all 345 frozen source18 records.
- `review-preliminary/PRESERVATION-RESULT.json`: result SHA-256 `085153429f70bf013b293d633f680b1be25f589c750de7771afd1db4ca14efff`.
- `verify-preservation-source18.py`: new additive verifier SHA-256 `f8cff6e4de2acf01b5ebf2e4ac2b867787f1778e37c42f589ab7725d38dce05d`.
- `verifier-derivation.diff` and `DERIVATION-REVIEW.json`: exact derivation, checks and limitations.

The original `preservation19` verifier and receipt remain unchanged. All new writes are inside `preservation20`; no canonical repository file was modified by this check.

## Final mode

After source18 finishes successfully and its preserved qualified controller is installed in the repository, the same verifier can run with `--qualification-mode complete` in a **fresh** output directory. It requires explicit final pins for `--source-results-sha256`, `--controller-binding-sha256`, `--controller-sha256`, and `--controller-bytes`. It retains the exact source18 manifest pin and requires **669 passed, 0 failed, 21 ignored registrations and 40 targets**. A different actual result fails rather than being silently accepted. Complete mode has not been executed.

Other required arguments remain `--baseline-archive`, `--repo`, `--source-dir`, `--prior-source-dir`, and `--output`. The preliminary run used `recovered/aegis-0.6-work-in-progress-checkpoint15.zip`, `aegis-checkpoint15/aegis-network-os`, `qualification18`, `qualification17`, and `preservation20/review-preliminary`, respectively.

The audit file is continuing to develop, so this receipt binds its observed snapshot, not future revisions. The verifier's final invocation should occur during a quiet report/package window.
