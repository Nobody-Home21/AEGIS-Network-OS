# Exact-input controller and Rust qualification

`scripts/qualify-source.py` binds an optimized controller and the complete host
Rust test matrix to one unchanged source snapshot. Without `--execute`, it
prints the plan and does not freeze files, invoke Cargo or create outputs.
Run it after the source owners have finished their edits:

```sh
python3 scripts/qualify-source.py --execute \
  --cargo /absolute/path/to/toolchain/bin/cargo \
  --output /absolute/path/outside/repository/new-qualification-directory
```

The selected Cargo installation must have sibling `rustc` and `rustdoc`
executables. The runner uses the existing dependency cache with `--locked
--offline`, one build job, and `--test-threads=1`. It does not change `HOME`.
Only the explicitly listed build-environment variables are inherited; appliance
diagnostic switches and provider credentials are not passed into the host test
processes. Source and native fixtures remain separate gates.

## Inputs and artifacts

The input manifest and compressed source snapshot include Cargo manifests and
lockfile, Rust source, embedded web assets, all files under `tests`, configuration
fixtures, scripts, the complete Buildroot appliance recipe/overlay/patch inputs, and the
complete native validation tree, including backend patches and source catalogs.
Generated Python bytecode is excluded. Exact paths and inclusion rules are in
`frozen-inputs.json`. File contents, modes and modification times are checked
after the release build, after test compilation, after each test target, and at
completion. Added or removed inputs also fail that check. External Cargo
configuration files are bound by presence and digest without copying their
potentially private contents. Cargo, rustc and rustdoc versions and executable
digests are recorded.

The release executable is copied immediately to `bin/aegis`; `controller.json`
binds its digest to the frozen manifest. That receipt initially says the source
matrix is incomplete. It is updated only after the final result is written,
allowing served UI checks to use the exact preserved executable while Rust
qualification proceeds against the same frozen sources.

Cargo metadata supplies the complete expected target inventory. The runner
builds all targets with `--no-run` and reads exact executable paths from Cargo's
JSON artifact messages, so it does not assume a `target/debug/deps` layout.
Every registered test harness is listed in libtest's `pretty` format, which
includes its explicit inventory count even when the harness is empty, and
executed once, followed by the
registered library's doctests. The result parser requires agreement between
registered test names, individual outcomes, ignored names and each harness
summary; missing, duplicated, filtered or ambiguous results cannot produce a
pass. Tests execute using the ordinary Cargo test profile. The optimized
controller receives its separate version check and subsequent served UI and
appliance gates.

When a production source freeze has already produced a candidate binary, pass
`--expected-controller-sha256` with its exact lowercase digest. The runner
requires its optimized output to have that same identity before starting the
test matrix. It cannot silently qualify a different controller while served
UI or image tests continue using the earlier candidate.

`source-results.json` contains per-target counts, exact commands, durations,
source checks and log digests. Ignored checks are listed with their reasons and
never counted as passes. Their source-bound executables are preserved under
`diagnostics/` for the separate guest workflow. Each command has bounded runtime
and output, with logs and its own receipt retained on failure. Existing output
directories are rejected; a retry requires a new output directory, preserving
the original evidence.

`python3 scripts/test-qualify-source.py` exercises the accounting and input-drift
checks with synthetic temporary files only. It does not run Cargo or native
network operations. Actual appliance packet behavior, image construction,
installation and disk-only persistence require their own matching-image
receipts and are not implied by the host source result.
