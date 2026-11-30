# Native adaptive response coexistence gate

`tests/native_coexistence.rs` defines one diagnostic case named
`guest_adaptive_utm_geo_qos_ips_coexistence`. It is ignored in ordinary source
tests and requires a disposable appliance guest. A successful build or an
ignored source-test result does not qualify the case. The native execution
receipt is required before reporting a pass.

## What the case establishes

The case starts the shipped controller as a live actuator with the normal EVE
reader, authenticated ICAP evidence reader, local response scheduler, bounded
proposal validator and native transition coordinator. It does not import an
`Evidence` object, submit a proposal or construct an `ActiveAction`.

Two independent client namespaces use `192.168.50.100` and `192.168.50.101` on
an isolated LAN. A separate origin namespace serves harmless HTTP files and
TLS downloads. The default client is allowed to download clean files through
the real Squid, ICAP, ClamAV and Redis services. HTB/FQ-CoDel class counters
must increase on the proxy's actual WAN origin path. A separate origin at
`192.0.2.44` is in a diagnostic country blocked by an internally imported CSV;
requests to it must fail and increase the geographic output rule's counter.

The suspect client first requests the standard harmless EICAR test string
over inspected TLS. The real scanner must withhold its content and write an
authenticated malware record identifying the client and actual upstream IP.
That single event must not cause containment. The same client then sends one
harmless HTTP marker through the routed Suricata NFQUEUE path. Its diagnostic
rule emits a high-severity alert while allowing the request. The two native
events must cause exactly one `adaptive-…` `block_host` action for that client
in the LAN zone, with a 20-second maximum duration and one-action budget.

The case verifies the exact cited evidence IDs against the original EVE bytes
and scanner record, then requires actual routed and proxy requests from the
suspect to fail and increment the corresponding native containment counters.
The second client's clean routed and scanned TLS traffic must still work.
Geographic denial and native queue counters must continue to work during the
same active action; the queue ownership check must still succeed.

The test waits for real wall-clock expiry. It does not call the expiry API
with an artificial timestamp. Both routed access and freshly inspected proxy
traffic must return for the suspect, the proxy ACL must be reconciled, and the
configuration and queue ownership must remain unchanged. The receipt records
the observed decision delay as a diagnostic measurement, not a response-time
service level guarantee.

The proxy restoration control allows up to eight seconds for the already
requested native Squid reload: state expiry is committed before its
asynchronous SIGHUP takes effect. Only a proxy CONNECT 403 or Squid's specific
`ERR_ACCESS_DENIED` HTTP 403 is accepted while waiting. Scanner-error 403s and
unrelated transport failures fail the case. A new successful native scan,
with a new record after the scheduled expiry and a Redis metadata hit, is
required before the case can pass. The receipt records native set absence,
routed recovery and scanned proxy recovery times separately. The actuator
remains running throughout; this does not independently qualify kernel timeout
behavior during a controller outage.

An independent harmless `drop` marker proves a real Suricata IPS verdict with
a matching `blocked` EVE event. This routed plaintext inspection path is
separate from the proxy's decrypted-object antivirus path. The case makes no
claim that Suricata receives the proxy's decrypted HTTP content. It also makes
no claim about remote-model quality, automatic executable-code generation,
general attack coverage, production load capacity or installed-disk
persistence.

## Execution boundary

The runner requires a pristine child network namespace, the dedicated
appliance marker, guest root, and the exact expected SHA-256 of the shipped
`/usr/bin/aegis`. It refuses unknown or configured interfaces, addresses,
routes and existing firewall tables before changing anything. Inert kernel
fallback tunnel interfaces are accepted only by their expected names and
kinds with no UP state, alias or master.

It creates a private mount namespace and binds fresh diagnostic directories
over `/var/lib/aegis` and `/run`, so fixed appliance service paths cannot alter
the initial guest's controller or native-service state. It then creates only
the three named diagnostic peer namespaces. The HTTP markers exist under the
temporary fixture directory and never enter the product detection-rule bank.

Use one guest at a time, with approximately 6 GiB RAM for the complete signed
ClamAV databases. The database directory must be staged on the read-only
diagnostic medium outside `/var/lib/aegis` and `/run`. All three complete CVD
files are copied without modification, their digests are checked, and the
normal native scanner verification and freshness settings remain enabled.
Cold native-service startup has a 300-second fixture deadline. Each HTTP
negative control has a three-second curl deadline and an independent bounded
child-process wait.

The shipped diagnostic wrapper is
`appliance/validation/coexistence-native-selftest.sh`. Its medium must contain
`native-coexistence`, `expected-coexistence.sha256`,
`expected-controller.sha256`, and the complete `signatures` directory. The two
digest files contain the respective exact lowercase SHA-256 values. The
wrapper verifies the medium is read-only, creates private mount and network
namespaces, and binds a read-only, `nodev,nosuid` alias below `/tmp` before
starting the fixture. This is necessary because the normal diagnostic mount
at `/run/aegis-native-fixture` becomes hidden by the fixture's private `/run`.
It unmounts only its own alias and exports the bounded native log and JSON
receipt.

For an equivalent independently isolated runner, the outer guest harness must
provide these values and preserve its exact image, controller, fixture and
diagnostic-medium identities. The CVD directory and executable must remain
visible after `/run` is isolated:

```sh
AEGIS_NATIVE_GUEST=1 \
AEGIS_NATIVE_COEXISTENCE=1 \
AEGIS_EXPECTED_CONTROLLER_SHA256="$frozen_controller_sha256" \
AEGIS_UTM_SIGNATURES="$verified_diagnostic_cvd_directory" \
  /usr/sbin/ip netns exec "$fresh_diagnostic_namespace" \
  "$frozen_coexistence_fixture" --ignored --exact \
  guest_adaptive_utm_geo_qos_ips_coexistence --nocapture --test-threads=1
```

The test prints `NATIVE_COEXISTENCE_GATE` only after its assertions succeed.
Its `qualification.json` records the native action, original sensor records,
controller identity, unchanged CVD hashes and explicit scope exclusions.
Failure diagnostics include bounded process logs, EVE records, the native
ruleset and queue counters. A failing native run must be retained; later
fixture corrections require a newly identified executable and receipt.

