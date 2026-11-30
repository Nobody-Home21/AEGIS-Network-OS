# Antivirus loaded-generation and freshness review

This is a read-only source and static-binary review. It adds no native test
result and changes no production code. Exact source, installed manual, native
ELF, signed package and candidate 10 image bindings are in `REVIEW.json`.

## Enforced contract

The `loaded_engine_generation_observed: false` status field is deliberate.
`utm::signature_status` reads only the daily database's disk header and always
sets this field to false. It does not contact clamd. The successful full UTM
fixture prints that status after its separate non-mandatory HTTP-cache control
has disabled antivirus and after `utm::stop` has stopped the stack.

The mandatory broker independently calls clamd's socket `VERSION` command before
each scan and again before accepting a clean result. It checks the dedicated
socket peer UID, response bounds, nonzero database generation and valid timestamp.
The timestamp must be no more than 300 seconds in the future and no older than
`signature_max_age_hours` (72 hours by default, configurable from 1 to 720).
The same check precedes ICAP listener readiness. A missing, invalid, old or
changed reported identity cannot authorize a clean result.

Static inspection of the exact shipped ClamAV 1.4.6 daemon shows that its socket
VERSION formatter obtains its database values from the current engine through
`cl_engine_get_num`, fields 8 and 9. Decoding the matching library's switch tables
shows direct reads from engine memory. This socket path differs from the
binary's separate command-line version formatter, which reads CVD headers.
The captured static disassemblies and switch decoding are included alongside
the receipt; neither inspected executable was run.

Consequently, newly written disk files do not themselves reset the broker's
running-engine age check. Fresh files on disk cannot make an engine whose
reported timestamp exceeds the configured limit pass that check.

## Reload and convergence limitations

The generated configuration sets `SelfCheck 60` and
`ConcurrentDatabaseReload no`. The updater daemon uses `NotifyClamd` after
downloads; the one-shot updater requests reload with SIGUSR2 only on an exactly
owned clamd process. The installed native manuals describe non-concurrent reload
as blocking scans while the new engine loads. Scanner failures and request
timeouts remain blocking outcomes in the broker.

An updater completion or `reload_requested` receipt is not an acknowledgement
that the running engine has loaded the new generation. Aegis does not compare
the loaded generation with the newest disk header. Its supervisor detects owned
process failures and interrupted starts; database-generation lag alone does not
trigger restart.

Thus an engine **older than the latest disk files but still within the allowed
age** can continue to authorize freshly scanned objects before reload takes
effect. An engine **older than the configured maximum age** cannot pass the
broker's identity check. No reload-delay or reload-failure experiment was
performed by this review, and no unconditional time-to-convergence is claimed.

## Redis and per-file scope

Redis keys bind object digest, the complete VERSION-response identity digest and
the UTM policy digest. Records also validate object length, scan time and TTL.
Every mandatory request still receives a fresh scan of the original and each
independently expanded archive member, including on a metadata hit. A changed
post-scan identity invalidates clean delivery and clean-cache publication.

VERSION does not attest every loaded bytecode or custom-signature file. Neither
the cache nor the status API supplies that missing per-file attestation. The
supported claim is age-checked engine metadata and fresh mandatory scanning;
it is not guaranteed use of every newest file already present on disk.

## Source locations

- `src/utm.rs`: `AntivirusConfig::default`, `validate`, `compile`,
  `start_service`, `update_signatures`, `signature_status`.
- `src/content_scan.rs`: `parse_engine_identity`, `engine_identity`,
  `verdict_cache_key`, `cached_verdict`, `scan_open_file`, `serve_icap`.
- `src/extensions.rs`: `services_degraded`.
- `src/runtime.rs`: `reconcile_services`.
- `src/server.rs`: the bounded periodic service-recovery loop.
- `tests/native_utm.rs`: final reporting order in
  `guest_utm_tls_antivirus_redis_gate`.
- `tests/utm.rs`: parser-age and cache-identity source regressions.

The earlier upstream C-source reader was unavailable and was not retried through
another network route. The exact native formatter finding above is explicitly
static ELF evidence, not a claim that upstream C source was retrieved. No new
network activity, guest, engine execution, scan or policy change was used to
produce this report.
