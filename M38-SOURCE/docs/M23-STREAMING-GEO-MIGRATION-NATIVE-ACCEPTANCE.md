# AEGIS M23 — Geo/IP streaming, migration and native acceptance

## Design and verified boundaries

### Geo CSV input (1 GiB binary)

- `/api/updates/upload` and `/api/updates/chunk` continue to authenticate each request. A single upload is limited to **1,073,741,824 bytes** and chunks are limited to **262,144 bytes**. Files are written to the appliance's private update inbox, not held in an HTTP body.
- `POST /api/geo/import` now invokes `Manager::with_completed_upload`, retaining the inbox lock and an open, size-verified file for the entire import. It never calls `read_upload` for Geo data.
- `geo::parse_csv_reader` hashes and parses input in bounded buffers. Individual CSV records are limited to 132,096 bytes, fields to 4,096 bytes and at most 32 columns. IPv4/IPv6 endpoints use exact unsigned integer arithmetic; malformed headers, overlapping ranges and ambiguous columns are rejected.
- **A 1 GiB file is not a promise of 1 GiB of firewall rules:** imported records are still limited to **2,000,000** and compiled nftables artifacts to **192 MiB**. These deliberately separate limits protect stable operation on small appliances.
- The parser retains validated IP ranges, not the source CSV. Depending on number of entries, it may still require hundreds of MiB for ranges, sorting and compiled rules. A bounded external merge-sort pipeline would be required for a strict low-memory guarantee at two million rows.
- Publication uses a fresh private same-directory stage, a second streamed hash check, `fsync` and atomic rename followed by metadata publication. A failed import never enables Geo blocking or changes active policy. On startup, loading a selected database recomputes its SHA-256 and validates every row.
- The web form now allows 1 GiB per file, with separate IPv4 and IPv6 dataset slots. The upload loop uses file slices rather than reading a complete file.
- Read-only status requests use validated metadata, opened regular-file identity and file length, not repeated 1 GiB parsing or nftables compilation. The Web UI explicitly identifies the status catalog as **metadata-only**, not fresh SHA verification. Import and enforcement retain full SHA-256/range verification.
- Although total input is bounded, the maximum supported file size is not proof that a full-sized, high-density database will be accepted or run within a specified RAM budget; enforce the independent row and compiled-rule budgets and perform native memory/latency tests.

### Backup compatibility limitation — do not lose data

**The current `AEGISBAK` version 1 encrypted backup implementation is intentionally NOT a 1 GiB streaming archive.** It hex-encodes every normalized input and encrypts a single in-memory JSON document. Its total normalized source limit is 360 MiB, and encrypted output cannot exceed 768 MiB. Export explicitly **fails closed** if a selected Geo CSV exceeds 128 MiB; it never silently produces a backup without that active dataset. Keep the original CSV in separately protected storage with its exact SHA-256. An independently audited chunked, authenticated, streaming backup format and recovery UI must be developed and tested before claiming unified 1 GiB backup/recovery capability.

### Older state generations

- M23 continues accepting **authenticated version-1 encrypted backups carrying state generation 1, 2 or 3**, subject to the existing typed state, secret, network and native policy validators. Inspect shows the authenticated original generation before a restore can be staged. The result of restoring is current generation 4 source state.
- Old disk reuse **never** means migration. A different optical release or older state generation is kept detached and unchanged. The read-only installation API may describe the *fresh disk and reviewed backup* path; it never changes the boot slot or state mount based on the description.
- Restore remains a staged, separately confirmed transaction. Native service, network and management health must be observed before confirmation, and an expired or failed candidate must roll back. Snapshot migration must not import previous appliance kernel ownership, DHCP lease authority, runtime sessions or live AI actions.
- Signed A/B update staging still rejects cross-schema release swaps. There is no unsupported automatic in-place old-disk conversion.

### Native qualification (cannot be inferred from code or test definitions)

Use a separately supplied, **already compiled** M23 ISO and its exact initramfs and SquashFS with:

```bash
python3 scripts/qualify-m23-native.py \
  --iso /path/to/prebuilt-aegis.iso \
  --initramfs /path/to/verified-initramfs.cpio.gz \
  --rootfs /path/to/verified-rootfs.squashfs \
  --tool-root /path/to/pinned-native-vm-tools \
  --legacy-iso /path/to/verified-older-version.iso \
  --output /secure/ephemeral/native-results
```

This launches the existing BIOS/UEFI disposable QEMU installer harness without building images or touching host disks. Its checks cover blank-disk install, data-bearing disk preservation, disk-only reboot, persistent credentials, native network topology, core and extension policies, and old-disk isolation.

**The above harness does not presently perform a generation 1–3 encrypted backup restoration onto a fresh native disk**. That remains a separate required native test. The aggregate M23 gate therefore records `PARTIAL` even if both firmware paths pass; it will not forge a completed legacy migration receipt. Do not deploy without a full private native qualification and successful restore/reboot cycle for each supported generation.

## Acceptance gates

1. Source hash/mode preservation audit against M22; no missing files and only reviewed edits.
2. Rust unit and integration matrix including `geo_streaming_m23` and generation 1–3 encrypted recovery tests; zero failures.
3. JavaScript syntax and browser regression suites, particularly Geo upload and dynamic service graph.
4. Real-size 1 GiB Geo file on a bounded-memory VM and an oversize file refusal; verify no temporary leaks, digest matches original and reloaded nftables limits are enforced.
5. BIOS/UEFI native installed-disk tests with cold reboot, service lifecycle, hardware identity and state persistence.
6. Native encrypted backup export/inspect/restore/cold reboot/health confirm and forced-failure rollback for each state generation 1–3 and 4.
7. No release-qualified ISO or production readiness claim without all requirements actually passing.

**This delivery is source-only. No ISO was compiled or represented as M23.**

## Current handoff validation receipt

This source-only M23 handoff was generated without compiling an ISO. The executing
host provides Python, Node and file integrity tools, **not Cargo, rustc, or QEMU**.
The M23 Python contract checks, fail-closed native-runner checks, native installer
credential/SSH receipt unit checks and source qualification-accounting unit checks
were run successfully. Actual Rust compilation, 1 GiB guest memory tests,
BIOS/UEFI native installation, reboot and authenticated generation-1/2/3 backup
restores are **unexecuted**. The native harness is deliberately non-passing
without those results; an earlier ISO must not be passed off as M23.

### Explicit release blockers

1. Produce an exact-source M23 controller/ISO **in an external Linux build host**;
   the package contains source, **no ISO** by operator request.
2. Execute Cargo tests including `tests/geo_streaming_m23.rs` and all backup,
   update, installation and native-security gates against the frozen source.
3. Execute the isolated QEMU BIOS and UEFI installation/reboot/persistence gate;
   run actual separately sourced generation 1, 2 and 3 authenticated backup
   restores on fresh installed disks, with cold reboot, service/credential
   checks, rollback, and old disk byte-for-byte comparison. The included gate
   explicitly records partial status until this separate evidence is available.
4. Develop and qualify a chunked authenticated backup format if backing up a
   selected Geo CSV over 128 MiB **inside** a backup is required. Existing
   version-one backup fails safely and will not silently omit it.
5. Prove peak RAM, disk headroom, upload fairness and nftables compile latency
   with one GiB physical fixture workloads on the target hardware.
