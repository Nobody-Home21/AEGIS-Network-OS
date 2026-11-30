# AEGIS UTM proxy and complete-object antivirus

This module implements a typed explicit web proxy configuration, Squid TLS bump
configuration, an AEGIS ICAP response broker, a bounded ClamAV INSTREAM client,
Redis verdict caching, inspection-CA custody, and an owned native service
lifecycle. The modules are `src/utm.rs` and `src/content_scan.rs`. Availability
of those Rust modules is not proof that the corresponding appliance image ships
the required native programs or has passed native traffic qualification.

## Configuration and activation

`Policy.utm` is optional for older configurations and defaults to a disabled UTM
service. Mandatory antivirus is selected in the default UTM configuration;
enabling the proxy requires the native scanner and a usable signature database.
TLS bump is separately enabled after establishing client trust in the inspection
CA. This avoids silently presenting an untrusted replacement certificate to all
clients during a software update.

The explicit listener binds a numeric unicast address and an unprivileged port.
Client networks are unique canonical CIDRs, with default routes and multicast
networks rejected. The listener is not an unrestricted forwarding proxy.
CONNECT ports, per-client connection limits, future CA-generation defaults, object/archive limits,
timeouts, cache sizes and Redis TTLs have bounded typed fields. Input values
cannot inject native configuration lines or arbitrary commands.

`enforce_proxy` requests firewall denial of direct web TCP ports and UDP/443 for
the configured clients. The firewall compiler must install those rules before
its established-connection acceptance and must separately allow scoped access
to the configured proxy listener. This controls the specified paths; it is not
a claim to identify every tunneling protocol or QUIC use on arbitrary ports.

## Native service boundary

Live configuration and process mutation requires root and the exact dedicated
appliance marker. The service lifecycle uses fixed native programs and typed
arguments; it does not execute a shell or model-provided commands.

| Service | UID/GID | Responsibility |
| --- | --- | --- |
| `aegis-proxy` | 65520 | Squid and generated destination certificates |
| `aegis-scan` | 65521 | ClamAV and its verified signature updater |
| `aegis-redis` | 65522 | Disposable verdict metadata cache |
| `aegis-icap` | 65523 | Complete-object holding and verdict enforcement |

The broker has supplementary access to the scanner and Redis socket groups.
Every service starts without root privileges and with `no_new_privs`. ClamAV and
Redis expose Unix sockets. The ICAP service binds only `127.0.0.1:11344` and the
proxy provides client metadata to it. The broker verifies the peer UID for its
ClamAV and Redis socket connections.

The root-owned process journal records boot identity, PID, process start time,
executable identity and full-argument digest. Stop/reload operations verify that
identity and use Linux pidfds, avoiding signals to an unrelated reused PID.
Failure to identify or stop an owned service is an error, not permission to kill
an unknown process. Before each fork, a private nonce-bound startup intent is
persisted. The child records and fsyncs its exact PID, start time and private
session before executing the native daemon. An inherited operation lock keeps a
replacement controller from treating the still-running pre-exec child as an
empty startup. Recovery checks the boot, namespace, closed native service,
arguments, UID and birth identity, and withdraws that exact interrupted service
and its proven helpers. The intent remains until full process identity is
durable and the endpoint is ready. Malformed or unreadable pending entries
degrade health, including when the desired UTM policy is disabled.

Service startup is ordered: Redis when selected, ClamAV, its explicitly enabled
automatic updater, ICAP, then Squid. An unsuccessful startup stops the services started
by that operation; the surrounding controller transaction restores prior policy.
ClamAV has a bounded 180-second cold-start allowance for loading the complete
signed database. Qualification measured approximately 95 seconds on the
one-vCPU emulated guest; native host loading took approximately 11 seconds.
Other native endpoint readiness checks retain their 15-second bounds. Runtime
status exposes those limits, and the controller/supervisor budgets include the
longer cold start. The proxy is not exposed before scanner and broker readiness.
Squid also requires the OS-provided writable `/dev/shm` tmpfs. Native diagnostic
wrappers verify its `root:root` ownership, mode `1777`, and
`rw,nosuid,nodev,noexec` mount flags; they do not create a substitute mount.

Runtime files are under `/run/aegis-utm`. Durable data is under
`/var/lib/aegis/utm`, outside the controller's exchanged state bank and inside the
installed persistent volume. Deployment/backup qualification must include this
separate durable subtree. An immutable-root build must not accidentally place it
on the volatile `/var` filesystem.

## TLS inspection and CA lifecycle

The compiler produces an explicit SSL-bump listener with dynamic destination
certificates and required upstream certificate validation. It never emits
blanket peer-verification bypasses. The inspection CA is independent from the
management HTTPS certificate.

The CA helper generates an RSA-3072/SHA-256 CA or imports bounded PEM certificate
and key data. It verifies key pairing, CA constraints, certificate-signing usage,
current validity and expiry. Private keys remain protected; the status API returns
certificate metadata and digest, not key bytes. The old pair is retained during
replacement. Proxy services must be stopped during a CA change. Generated leaf
certificate cache entries are invalidated on rotation, and the new certificate
cache is initialized before service startup.

`proxy.tls.ca_default_validity_days` supplies the default for the next explicit
CA-generation request that omits a validity period. Its range is 1–825 days;
an explicit generation request overrides it. The older, previously unused
`certificate_validity_days` key is accepted as a compatibility alias, while
saved/API configuration uses the new name. Supplying both keys is rejected.
Changing this preference does not rotate or extend the current CA. It is not a
bumped-leaf lifetime cap: pinned Squid normally mimics the validated origin's
certificate dates, and client trust still requires a valid signing CA.

Managed clients must trust the public inspection CA. Aegis's CA file does not
install that trust on a remote endpoint by itself. Certificate pinning and origin
server mutual TLS can prevent interception. Explicit domain exemptions are
spliced and are **uninspected**. Other unsuccessful handshakes fail; no automatic
fallback silently turns a required-inspection session into a tunnel.

Enterprise origin trust can add up to 16 public CA certificates in
`proxy.tls.upstream_ca_certificates_pem`, with a 256 KiB total bound. Aegis parses
each single-certificate PEM, excludes private keys and duplicates, and validates
CA constraints, signing usage and validity before native activation. It writes
the bundle to a controlled runtime path and keeps system roots enabled with
`default-ca=on`. Adding an enterprise CA does not disable origin hostname or
certificate verification.

The shipped Squid build must support OpenSSL, certificate generation and ICAP;
the selected configuration is parsed before activation. Squid's reference lists
these directives for v6/v7 and marks them unavailable for v8. The build must be
selected by supported capabilities and current maintenance, not by assuming a
newer major contains the same features.

## Full-object download decision

The ICAP service supports OPTIONS and complete RESPMOD transactions. Squid is
configured without preview and without ICAP bypass. Each response is held in a
private bounded spool file. Original HTTP headers and body are not sent to the
client before a permitted verdict.

The broker checks bounded protocol headers, duplicate framing fields, exact
encapsulation offsets, chunk delimiters, complete body length, and HTTP response
context. It refuses incomplete objects, 206/range responses, unsupported content
encodings, excessive object sizes, malformed transactions, and body mismatches.
Identity and gzip representations are supported; unsupported compression is a
blocking outcome, not a clean scan. Metadata-only HEAD/204/304 responses contain
no payload and are handled separately from scanned objects.

ClamAV receives the complete object through the binary-length-prefixed INSTREAM
protocol. Only the exact successful scanner response permits content delivery.
Virus findings block. Encrypted/broken objects, archive expansion/recursion/file
limits, scanner errors, protocol errors, stale signatures and timeouts also block.
The ClamAV configuration turns inspection-limit and encrypted-object alerts on
so that incomplete inspection cannot silently become a clean result.

The default limits are 32 MiB per original object, 128 MiB expanded content,
12 archive levels, 4,096 archive entries, four simultaneous scans, 45 seconds per
scan, and 120 seconds per complete transaction. The configurable bounds are in
the typed validator. Slow/infinite streams and oversized downloads cannot obtain
a complete-object clean verdict in this profile. Administrative exceptions must
be represented as reduced coverage, not described as equivalent protection.

The managed scanner runs with UTC time. Its VERSION response identifies engine,
database generation and signature time. Missing, future or excessively old
database information is rejected. A database identity change during a scan
invalidates its clean result. With no owned updater daemon, the update operation
runs native `freshclam` as the scanner account and then requests reload only on
an identified, AEGIS-owned ClamAV process. FreshClam verifies downloaded database
signatures; ClamAV separately verifies databases when loading them. An
up-to-date check does not claim to have freshly downloaded every existing file.

Automatic downloads are independently controlled by
`antivirus.automatic_updates`, which defaults to false, including when omitted
from an older configuration. `update_checks_per_day` is a retained value from
1 to 50, defaulting to 12. The periodic FreshClam service starts only when UTM,
antivirus and automatic updates are all enabled. Turning off the updater keeps
mandatory scan/freshness checks and the explicit manual update operation;
turning off antivirus or UTM retains the updater preference but stops its
daemon. Status separates configured intent, effective enablement and the
observed owned updater process. The native qualification fixtures explicitly
opt into the updater where they assert its five-service restoration.

When the owned updater is running, a manual request wakes that daemon instead
of competing for its log lock. FreshClam installs its SIGUSR1 handler only while
idle. Aegis briefly pauses the exact process through its pidfd, checks that the
wake signal is caught and unblocked, queues it, and resumes through the same
pidfd. Error paths also resume the captured process. If no safe wake handler is
installed, the operation reports `busy` and leaves the scheduled updater in
control. A dispatched wake reports `requested` with `completed: false`; neither
state is presented as a verified completed database download. The one-shot
bootstrap reports completion only after the native updater exits successfully.

## Independent archive inspection

Aegis independently validates supported archive representations before accepting
a native antivirus result. Native ClamAV 1.4.6 returned `OK` for a 279-byte ZIP
that expanded to 128 KiB despite a 16 KiB file limit, 64 KiB scan limit and
`AlertExceedsMax` being enabled. Both the native host test and the full-database
appliance guest reproduced this behavior. A native `OK` therefore cannot
authorize archive delivery on its own.

| Representation | Independent acceptance requirements |
| --- | --- |
| ZIP32 stored or Deflate | Complete contiguous local/central layout, agreeing names/flags/sizes, terminal Deflate stream, actual output length and CRC, valid optional data descriptors |
| gzip, including concatenated members | Bounded headers, actual decoded output, header/body CRC where applicable, matching trailers, no unaccounted trailing bytes |
| POSIX ustar, including gzip-wrapped ustar | Header checksums, complete regular files/directories, zero padding and termination records, no hidden trailing data |

Every decoded byte contributes to the aggregate budget, including intermediate
nested archives. Each materialized member also obeys the per-file object limit.
File count, depth, metadata size and wall-clock time have independent bounds.
Advertised archive sizes never replace actual decompressed-byte accounting.
Member files have random private names and are removed on completion or error;
archive paths are never extracted into the filesystem. Links, path traversal,
duplicate names and ambiguous metadata are blocking outcomes.

The original object and every validated expanded member receive fresh ClamAV
scans within one aggregate native-scan deadline. The broker withholds the
original response until all required checks succeed. A canceled transaction
cannot release its concurrency slot while its bounded decompression worker is
still active.

Encrypted ZIP, ZIP64, multi-disk ZIP, unsupported methods/extra fields, TAR links,
sparse/extended-header variants, and recognized unsupported formats such as
RAR, 7z, CAB, bzip2 and xz are rejected in this strict profile. That finite format
recognizer is not a universal detector of arbitrary containers embedded in
other formats. Other complete objects still receive the configured native
antivirus scan; the status API explicitly reports that universal container
recognition has not been established. These limits are not interchangeable with
a claim to inspect every possible file format or detect every emerging threat.

## HTTP cache and Redis verdict cache

Squid's ICAP response adaptation occurs before the HTTP object cache. Its
documented post-cache adaptation points are unsupported. Consequently this
implementation rejects HTTP object caching together with mandatory antivirus.
The generated mandatory path uses `cache deny all`. This is a concrete way to
avoid stale content being served from an unrescanned object cache.

HTTP object caching is independently supported when mandatory scan is disabled.
It uses Squid's Rock backend and bounded memory/disk/object settings. This is a
separate operating mode with different inspection coverage. Redis is not treated
as a built-in Squid object-cache backend.

Redis stores only clean verdict metadata. Its key includes the exact object
SHA-256, engine/signature identity and full UTM policy digest. The stored record
also contains object length and scan time. An entry with a different identity,
expired TTL, malformed value, non-clean verdict or inconsistent object size is
ignored. Every mandatory download still receives a fresh ClamAV scan, including
on a metadata cache hit. ClamAV's VERSION response does not attest every loaded
bytecode or custom signature file, so cached clean verdicts cannot authorize
delivery. The `cache_hit` field reports matching prior metadata, not skipped
inspection. Redis downtime, eviction or errors simply lose that metadata.
No exception returns a clean default. Redis has no TCP listener, restricted
GET/SET/PING access to its own key prefix, a configured memory limit and eviction
policy, and no persistence requirement. Authoritative policy and audit history
are outside Redis.

## AI integration and containment

The broker records bounded, rotating JSONL object-verdict evidence including
source address when supplied by the local proxy, object identity, scanner result,
actual upstream peer address, policy identity and cache-hit status. It omits
request URLs and original content. RESPMOD requests require a random shared
credential that only the managed proxy and broker can read. The root-owned
credential is excluded from public policy and stored in a protected Squid
include. Duplicate authentication or identity headers, invalid IP addresses and
unauthenticated transactions are rejected before they can create AI evidence.
Malware verdicts can feed the controller's existing evidence and bounded action
pipeline. Scanner outages and unsupported content are operational degradation or
coverage outcomes, not evidence that a client is malicious.

Active `block_host` decisions compile into exact-client Squid denies before
normal proxy allowances. Destination containment combines a destination ACL
with source networks from the action's explicit zone. Unknown or overlapping
zone identity is rejected instead of broadening the action to every proxy user.
Expired actions disappear on reconciliation. A single generated ACL file is
published atomically. The current reload implementation skips the signal only
when the exact owned process, configured listener, compiled configuration and
previously acknowledged ACL digest still agree. A changed ACL is covered by a
private pending receipt before the broker snapshot and ACL are replaced. After
signaling the owned Squid process, Aegis waits up to 15 seconds for a replacement
listening socket owned by the same process, then records the acknowledged
generation. It does not treat successful signal delivery as listener readiness.
The lifecycle lock covers this entire operation. Interrupted or malformed
receipts report degradation; recovery uses the separate process ownership
journal and withdraws the interrupted service before rewriting its configuration.
These acknowledgement records are ephemeral runtime state, not backup authority.
Squid ACLs have no native expiry, so an actuator outage can retain a stale
restrictive ACL until reconciliation resumes.
The controller must also apply kernel containment before established accepts
when it needs to terminate an already active tunnel/connection; a new HTTP ACL
alone does not retroactively reauthorize bytes in an existing spliced tunnel.

For mandatory scanned responses, the broker also checks a separate root-owned,
bounded, strict-schema containment snapshot after scanning and immediately
before releasing the original object. It uses the current time, authenticated
client address, actual Squid upstream peer address and the action's exact source
zone networks. A destination decision that arrives while an object is held can
therefore stop that object without denying every other zone. Missing origin
identity for an applicable scoped action blocks as a coverage failure. Policy
containment is reported as `policy_blocked`, not as a malware signature.

This final hold check cannot retract bytes already released to a client.
Explicitly spliced TLS streams and the optional mode without mandatory scanning
do not pass through this check. A zone-specific destination action cannot be
replaced by a global host-output drop: that would silently broaden its scope.
Existing stream teardown for those paths remains a distinct session-control
qualification requirement.

## Qualification

The image 10 supervisor retry reproduced a product defect after protected UTM
activation and confirmation had both committed: the unconditional empty-ACL
reload closed Squid's listener while the first client connected. The controller
remained healthy. The exact failed result and bounded diagnostics are retained
in [`run2-failed`](validation/m06-utm-supervisor-candidate10/run2-failed/VALIDATION.json).
The acknowledgement change described above addresses that boundary in source;
its new controller and disposable-guest regression are still required before
claiming the supervisor gate passes. The original first-fetch assertion and
actual `S40aegis` restart assertions remain in place without retrying the request.

The listener acknowledgement is deliberately qualified to the pinned Squid
6.13 and source-reviewed 7.6 non-SMP `-N` paths. Both close their HTTP listeners,
parse and synchronize replacement configuration, and then create/listen on new
sockets. File descriptor numbers may be reused; the implementation requires a
different owned socket inode. Inode reuse can conservatively cause a timeout,
and is not treated as proof of a new generation. The exact source review is in
[`m06-squid-reload-source-review`](validation/m06-squid-reload-source-review/RESULTS.json).

The final candidate 9 source matrix passed 591 checks with no failures; 20
appliance diagnostics remain separately accounted ignored cases, not source-test
passes. The exact report is
[`m06-source-candidate9/run3/source-results.json`](validation/m06-source-candidate9/run3/source-results.json).
The UTM source checks cover broker protocols, archive integrity and resource
bounds, canceled-worker concurrency, log-rotation signals, orphan-helper removal,
failed-journal startup cleanup, and safe updater wake versus default-signal and
forged-identity cases. Startup recovery tests exercise actual child birth
records, refusal of forged
identities and malformed pending entries, prevention of exec when the durable
write fails, and a killed launcher while its real fork child is paused before
recording its birth. The inherited lifecycle lock remains held through that
interruption. Real-child lifecycle regressions also cover an exec crossing a
process observation, opaque Linux process names, terminal/reaped processes and
uncertain same-session helpers. The protocol checks
include a real TCP ICAP hold-before-verdict test and rejection of unauthenticated
verdict/evidence injection.
Native Squid 6.13 parsed both generated TLS+mandatory-ICAP and TLS+Rock-cache
configurations without fatal diagnostics. That host check substituted the
current account and staged helper/support-file paths; it does not qualify
appliance account ownership or intercepted TLS traffic. A follow-up regression
test rejects Squid's observed zero-exit-status/fatal-diagnostic failure mode.

Official `freshclam` downloads and its database verification succeeded for
daily generation 28193, main generation 63 and bytecode generation 339 during
native QA. Downloaded databases are diagnostic inputs, not bundled source
artifacts. Native Redis and ClamAV accepted the generated configuration far
enough to reach socket setup, then the host sandbox denied Unix socket creation.
Exact native service and complete traffic tests therefore require the appliance
guest; socket setup failure is not recorded as a passing engine test.

A separate rootless check used the pinned FreshClam 1.4.6 executable to reproduce
the concurrent log-lock rejection, perform the stopped-handler wake sequence,
observe a second update cycle, and confirm the daemon remained alive. Its mirror
was an intentionally unavailable loopback endpoint, so this checks native signal
behavior without claiming a successful database download.

The earlier candidate 5b standalone appliance ClamAV gate passed with all three complete signed
databases, the dedicated scanner UID and `no_new_privs`. The one-vCPU emulated
guest reached the real scanner protocol in 97,309 ms and passed clean/EICAR,
benign ZIP with an explicitly reported independent member scan, ZIP EICAR,
encrypted ZIP rejection, and the formerly bypassed 279-byte expansion case.
The expansion case now returns `limit_exceeded` from the independent guard.
This is a scanner/archive component result; the complete Squid/Redis/TLS and
actual product-supervisor gates remain separate results. The separately executed
final candidate 9 cold-load/profile selector also passed: complete database
readiness took 99,311 ms, and all six scan controls finished in 103.29 seconds.
That run used one emulated CPU, 6 GiB of guest memory, the dedicated scanner UID
and `no_new_privs`. Its exact inputs and structured scan outcomes are retained in
[`m06-clamd-candidate9/VALIDATION.json`](validation/m06-clamd-candidate9/VALIDATION.json).

The complete pipeline attempt on engineering candidate 6 reached the scanner
with the full databases but stopped before proxy traffic: Squid's shared-memory
creation failed because the immutable runtime had no `/dev/shm` mount. The
failure receipt is retained. OS initialization now provides the required mount;
the next packet and product wrappers verify a real root-owned mode-1777 tmpfs
with `rw,nosuid,nodev,noexec` before activation, without creating or mounting it
inside the test. A corrected image must pass the full traffic gates before this
OS fix establishes pipeline qualification.

The subsequent candidate 7 attempt verified the actual OS mount and reached
owned service readiness, a trusted bumped response, rejection of unauthenticated
ICAP metadata, and a Redis metadata hit with mandatory fresh scanning. It then
failed on a second numeric origin whose valid IP SAN did not match its CN.
Inspection of the authenticated Debian Squid 6.13 source confirmed that its
origin-name path ignored IP SANs and preferred CN over a conflicting DNS SAN.
The original failed packet receipt is retained; the later Geo/QoS, malware,
rotation and restart assertions in that run were not reached.

The narrow native correction uses OpenSSL's IP SAN check for numeric origins
and its DNS check with SAN precedence and no partial wildcards for DNS origins.
It leaves chain verification, generic ACL name matching and origin SAN copying
in place. The engineering build retains all patches from the authenticated
Debian source package. Its four executable replacements require their own source,
patch, compiler, feature and actual rotation-probe provenance, separate from
the original signed binary-package closure. The versioned Squid 7.6 source-profile
port has source-application checks; that is not a compiled 7.6 traffic result.
A second independently retained native revision fixes bracketed IPv6 identities
at both the SNI and origin-certificate boundaries. It accepts only complete,
valid numeric IPv6 brackets, omits SNI for numeric origins, and fails closed on
malformed identities, embedded NUL bytes and unexpected numeric-parser failures.
The original SAN1 source, binary and failed receipts remain unchanged. The SAN2
native build and its corresponding-source artifact have separate hashes and
verification records in
[`m06-squid-san2`](validation/m06-squid-san2/NATIVE-BUILD-AND-HOST-PROOF.json).

The source tests cover closed configuration fields, injection rejection, cache
mode separation, upstream certificate verification, scanner verdict parsing,
signature freshness, cache identity invalidation, exact/zone-scoped containment,
partial/unsupported file rejection, symlink rejection, CA mismatch preservation,
bounded ICAP parsing and withholding original bytes until a complete verdict.
The CA checks read only decoded basic-constraints and key-usage extensions;
subject text cannot impersonate CA attributes. Service ownership includes the
boot ID, process start time, executable, arguments, UID, private session and
network namespace. Each remaining helper is individually checked and signaled
through its own pidfd. Redis process-title rewriting is disabled to preserve
the recorded argument identity.

Squid cache-manager requests are explicitly denied to proxy clients. The
compiler pins `mime_table /usr/share/squid/mime.conf`; native preflight requires
an ordinary, root-owned, non-writable-by-others support file of at most 256 KiB.
Both OS profiles normalize their packaged MIME data to that location. The unused
ICMP peer-selection helper is explicitly disabled with `pinger_enable off`.
The proxy keeps its dedicated unprivileged identity and receives no raw-socket
capability for a helper that the managed configuration does not use.

The pinned native engine can still log an empty `Unknown TLS option` warning
when parsing `min-version=1.2`. An exact-source trace and native option readback
identify an empty leading-delimiter token; both lower-protocol disable flags
are then applied. A separate host-native differential allows a valid TLS 1.1
origin with a diagnostic minimum of 1.1 and rejects it with the managed minimum
of 1.2 before any original HTTP request. Account/support paths and the deliberate
legacy-protocol control settings are disclosed in
[`m06-squid-tls-minimum/VALIDATION.json`](validation/m06-squid-tls-minimum/VALIDATION.json).
This result establishes that the warning does not discard the configured
outgoing minimum; it is distinct from the appliance TLS identity matrix.

The controller's 15-second maintenance loop rotates the diagnostic `cache.log` at a
2 MiB observation threshold using the native build's rotation signal and the
exact owned pidfd. The pinned Squid 6.13/7.6 profiles use SIGUSR1. Async storage
configure options do not establish the rotation signal: a native owned-child
probe disproved the earlier SIGQUIT inference for Debian 6.13. Unknown or
ambiguous release metadata fails preflight rather than selecting another signal.
Rotation must replace the active inode within three seconds. Two archives are
retained and each is capped at 2 MiB by keeping its tail through a checked
regular-file descriptor. The active log can grow between maintenance polls;
the threshold is not a claim of a hard instantaneous byte limit. The native QA fixture
rotates three times with a deliberately corrupted daemon PID file and then
checks continued inspection, ensuring that PID-file contents do not authorize
signals.

`tests/native_utm.rs` provides separately selected ignored appliance gates. The
TLS/AV gate checks real TLS interception, enterprise upstream trust, untrusted
origin rejection, authenticated metadata, complete identity/gzip downloads,
EICAR withholding, range/encoding/size rejection, live held-object containment,
benign ZIP member scanning, ZIP EICAR withholding, encrypted ZIP and actual
archive expansion-limit rejection, forged-size, nested, truncated and recognized
unsupported archive rejection, scanner/Redis outages, action expiry, owned
restart and explicit Rock caching. It also applies the compiled Geo output
policy to a distinct origin address while TLS, antivirus and Redis stay enabled:
an actual country deny counter must increase, no HTTP request may reach the
blocked origin, an unblocked origin remains usable, and reallow must restore the
scanned response. The combined test also installs real bounded HTB/FQ-CoDel
egress queues on its local-origin path, requires both origin-direction packet
selectors and the selected class's byte counters to increase on a clean bumped
response, and repeats malware withholding and Geo denial with those queues
active. It verifies exact queue ownership and an unchanged reapply after traffic.
This local-origin queue test does not measure WAN throughput or hardware offload.
The archive fixtures contain harmless text or the standard
EICAR test string; an encrypted object's inspection failure is distinct from a
malware verdict.
`appliance/validation/utm-native-selftest.sh` runs it in a fresh child namespace.

The shorter `guest_utm_tls_identity_gate` and
`appliance/validation/utm-tls-identity-selftest.sh` isolate this native certificate
boundary without loading the antivirus database. They require verified direct
IPv4/IPv6 origin certificates, four verified bumped identity cases, and actual
Squid name-mismatch callbacks with no original HTTP request for five negative
cases. Those cases cover a numeric CN/DNS fallback, conflicting DNS SAN and CN,
wildcard label boundaries and partial wildcards. An untrusted-chain negative
keeps chain validation in scope. The fixture reports the public peer certificate
SANs and digest, never the CA or leaf private key. Its fixed private hosts file
is diagnostic-only; it does not change system DNS or disable verification.
The first corrected-engine attempt stopped at the diagnostic namespace guard;
that guard now recognizes only the kernel's exact, down, unconfigured fallback
tunnel names and kinds. The second attempt passed both strict direct IPv4 and
IPv6 secondary-SAN controls, then stopped before proxy activation because the
controller expected `configure options:` at the beginning of a version-output
line. The real native build prints that field after its OpenSSL version on the
same line. The third attempt reached a missing MIME-table default inherited
from the rebuilt native executable; an exact native parse differential isolated
that issue, and the compiler now supplies the canonical packaged path explicitly.
The fourth attempt loaded MIME data and started the actual SSL-bump listener,
then stopped because the diagnostic expected reqwest's peer-certificate response
extension for a CONNECT tunnel. The pinned reqwest 0.12.28 connector explicitly
disables that extension on tunneled connections. This observation limitation does
not establish a certificate-verification failure.

The next attempt passed the secondary IPv4 SAN through the actual bumped
connection, then encountered the pinned HTTP client's bracketed-IPv6 CONNECT
limitation. A strict native client isolated that diagnostic problem and exposed
a separate native Squid issue: the bracketed IPv6 authority was sent as SNI and
classified as a DNS identity. The SAN2 correction above fixes that actual native
boundary without changing certificate-chain verification.

All failed receipts are preserved. The corrected diagnostic retains the strict
HTTP/body control and separately observes the bumped public certificate with
native OpenSSL through CONNECT. That observer trusts only the inspection CA,
requires explicit IP or DNS verification and `verify_return_error`, and retains
stdin until a complete leaf and successful verification are observed. It then
requires a successful process exit and a leaf different from the origin's
original certificate. Exported diagnostics omit TLS session secrets.

**The complete strict identity selector passed on the exact candidate 9 image
in 25.14 seconds.** It verified all four bumped identities, all five native
name-mismatch rejections with no original HTTP request, and the untrusted-chain
negative. The image, controller, diagnostic executable, source inputs and logs
are bound by
[`m06-tls-candidate9/VALIDATION.json`](validation/m06-tls-candidate9/VALIDATION.json).
This result qualifies the actual engineering Squid SAN2 TLS boundary; it does
not substitute for the full antivirus/Redis/Geo/QoS pipeline,
product-supervisor or automatic native-evidence coexistence gates. The first
candidate 9 full-pipeline attempt passed native activation, clean TLS delivery,
authenticated metadata and Redis checks, then stopped at a diagnostic Geo-rule
identifier mismatch. The fixture had expected a two-family suffix for a policy
containing only one database. Its full failed receipt remains in
[`m06-utm-candidate9/run1-failed`](validation/m06-utm-candidate9/run1-failed/VALIDATION.json);
correcting that selector does not qualify the remaining packet assertions until
the actual retry completes.

The candidate 10 retry, with the same controller and a packaged bridge utility,
passed the actual combined Geo/TLS/ClamAV/Redis/QoS controls: country-policy
denial increased the output drop counter without reaching the origin; the
allowed control and subsequent reallow delivered intact content, and the
selected queue's bytes increased. Native log rotation, EICAR, gzip, archive,
partial-response and object-size controls also passed. The full case then
failed while waiting for the diagnostic slow origin, so it remains a failed
overall attempt. Its exact partial observations and unreached cases are in
[`m06-utm-candidate10/run1-failed`](validation/m06-utm-candidate10/run1-failed/VALIDATION.json).

A direct HTTP/1 reproduction isolated that next diagnostic defect: the origin
body exposed an exact length while requesting chunked framing, causing Axum to
add Content-Length and Hyper to reject the conflicting headers before any wire
bytes or slow-body notification. The corrected fixture uses an unknown-length
stream and a separate, consumable release token for each request. An actual
wire regression verifies the initial chunk, a 250-millisecond hold, completion
only after release, and cancellation/timeout without a false terminal chunk.
The original failure, before/after wire controls, precise Rust delta and rebuilt
R3 diagnostic identity are preserved in
[`m06-utm-slow-origin-framing`](validation/m06-utm-slow-origin-framing/VALIDATION.json).
No product code, inspection policy or existing packet assertion changed; the
remaining full-pipeline claims still require the native retry.

The product gate uses a separate disposable ephemeral guest with isolated NICs.
It imports the CA and enables/confirms UTM through the protected control API,
restarts the actual `S40aegis` supervisor, observes the initialization forwarding
guard, rejects readiness from a different live PID, and checks all five owned
engines, the pinned HTTPS frontend and clean/EICAR proxy traffic after restart.
It also permits the management port as an explicit CONNECT target, then proves
the proxy UID cannot reach local management and that the protected kernel rule's
packet counter increases while direct authenticated administration remains
reachable.
Its runner is `appliance/validation/utm-supervisor-selftest.sh`. Diagnostic CVDs
are explicitly staged outside the controller bank; this does not qualify the
product updater's Internet path. Only executed guest receipts qualify these
gates; their presence as ignored source tests is not a pass.

Real ClamAV threat coverage, Squid TLS traffic, CA rotation, signature download,
cache behavior, restart/rollback, installed disk persistence and both appliance
image profiles need their own native results. A passed mock or parser test must
not be reported as native antivirus or TLS interception qualification. Antivirus
and AI improve prevention; this implementation does not establish detection of
every ransomware family, encrypted payload or emerging exploit.

## Primary references

- Squid SSL bump: https://www.squid-cache.org/Doc/config/ssl_bump/
- Squid ICAP and cache placement: https://www.squid-cache.org/Doc/config/icap_service/
- Squid certificate generation: https://wiki.squid-cache.org/Features/DynamicSslCert
- Upstream certificate validation: https://www.squid-cache.org/Doc/config/sslproxy_cert_error/
- OpenSSL origin identity checks: https://docs.openssl.org/3.5/man3/X509_check_host/
- Squid cache backends: https://www.squid-cache.org/Doc/config/cache_dir/
- Squid log rotation: https://www.squid-cache.org/Doc/config/logfile_rotate/
- Squid log controls: https://www.squid-cache.org/Doc/config/debug_options/
- Redis security: https://redis.io/docs/latest/manual/security/
- Redis eviction: https://redis.io/docs/latest/reference/eviction/
- ClamAV daemon protocol: https://docs.clamav.net/manual/Usage/Scanning.html
