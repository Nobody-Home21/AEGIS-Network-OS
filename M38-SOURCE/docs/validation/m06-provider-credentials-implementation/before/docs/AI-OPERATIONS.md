# AI operations in AEGIS 0.6

AEGIS uses an external model service to propose bounded defensive actions. The model does not process every packet and cannot install arbitrary rules, execute commands, patch software, or change its own authority. Linux nftables enforces the compiled policy; a deterministic broker decides whether a proposal is eligible to become a temporary block. This document describes the implemented version, including its operational limits.

The source of truth for these behaviors is [the provider client](../src/ai.rs), [the isolated worker](../src/worker.rs), [the management service](../src/server.rs), [the runtime broker](../src/runtime.rs), and [the policy validator/compiler](../src/policy.rs). See [THREAT-MODEL.md](THREAT-MODEL.md) for the trust boundaries and [APPLIANCE.md](APPLIANCE.md) for image deployment.

## 1. Select an operating mode

The initial policy uses `observe`. The mode is a field in the authoritative policy: `policy.ai.mode`.

| Mode | Automatic local response | Scheduled model requests | Operator-requested model analysis |
| --- | --- | --- | --- |
| `observe` | Disabled | Disabled | A request can run, but its action is rejected by the current execution policy. |
| `assist` | Disabled | Disabled | Use `auto_apply: false` to create a reviewable proposal. A separate explicit activation is required. |
| `defend` | Local Suricata and configured adaptive packet/content responses are enabled. | Disabled | An operator can request analysis and choose whether to apply an eligible result. |
| `autonomous` | Local Suricata and configured adaptive packet/content responses are enabled. | Enabled, using the first configured provider. | Available with the same deterministic checks. |

In Assist mode, setting `auto_apply: true` does not bypass review: the proposal is rejected for automatic execution. Request analysis with `auto_apply: false`, review the result, then activate its ID. Activation validates the current policy and evidence again.

The local response loop runs on a one-second timer independent of the model-analysis timer. Its fixed playbook groups fresh, sufficiently severe `source: "suricata"`, `kind: "alert"` observations by source IP, destination IP, and authorized source zone. It requires at least `max(2, policy.ai.required_evidence_count)` distinct qualifying observations, then proposes a `block_destination` action for that zone, for at most 300 seconds or the policy's shorter duration limit. It considers at most eight groups per pass and uses the same broker as model proposals. The loop also evaluates configured adaptive packet/content responses: corroborated native findings, distinct malware objects and receipt-backed operator outcomes. It can operate without a model provider or while a model request is pending. These paths produce bounded typed actions, not new signatures or executable patches.

In Autonomous mode, a separate five-second scheduling loop considers model analysis. Requests require fresh evidence, a changed selection of evidence IDs, and at least 60 seconds since the last reserved analysis. There is one in-flight analysis at a time. The first provider in the configured list is the scheduled provider; there is **no automatic provider fallback**, retry chain, or consensus between providers. If a request fails, the existing firewall policy and independent local playbook continue to operate.

The loop intervals and provider response time mean model response is asynchronous and measured in seconds. Packet filtering and, when separately configured, inline IPS have their own execution paths. This release makes no hard real-time inference or throughput guarantee.

## 2. Supported provider protocols

Four actual adapters are implemented:

| `kind` | Request endpoint appended to `base_url` | Credential header | Configuration example |
| --- | --- | --- | --- |
| `ollama` | `/api/chat` | Optional bearer token | `http://127.0.0.1:11434` with explicit private HTTP opt-in |
| `openai_compatible` | `/chat/completions` | Optional bearer token | `https://api.openai.com/v1` or a llama.cpp API prefix |
| `anthropic` | `/messages` | `x-api-key` | `https://api.anthropic.com/v1` |
| `gemini` | `/models/{model}:generateContent` | `x-goog-api-key` | `https://generativelanguage.googleapis.com/v1beta` |

Use an API prefix, not the complete request URL. For example, a llama.cpp service exposing `/v1/chat/completions` needs `base_url` ending in `/v1`. An Ollama base URL must not already include `/api/chat`.

[providers.example.json](../config/providers.example.json) includes Ollama, llama.cpp, OpenAI, Azure OpenAI, Anthropic, and Gemini configurations. OpenAI, Azure, llama.cpp, and other vendors implementing the same chat-completions wire protocol use the single `openai_compatible` adapter. Those presets are not separate native integrations or a claim of model certification. Additional services can be configured only if their endpoint, bearer authentication, request fields, and response envelope match that adapter.

The Azure example expects a bearer token supplied by the operator; automatic Microsoft Entra token refresh is not implemented. Endpoints requiring a different authentication scheme or an `api-version` query parameter need a compatible gateway or additional adapter work. Native Amazon Bedrock authentication and Converse are not implemented.

**No model weights or model runtime are bundled.** Operate Ollama/llama.cpp separately or configure an external provider account. Replace every `SET_MODEL_ID`, model alias, deployment name, and hostname placeholder with a value supported by that service. Model choice, licensing, memory, context capacity, billing, and availability are the operator's responsibility; AEGIS does not download or train weights.

## 3. Transport, credentials, and output settings

### HTTPS and private HTTP

HTTPS is the default. Certificate-chain and hostname checks are enabled. There is no option to disable TLS verification. A private certificate authority can be added with an absolute PEM path:

```json
{
  "id": "lan-llamacpp",
  "kind": "openai_compatible",
  "base_url": "https://models.example.internal/v1",
  "model": "YOUR_MODEL_ALIAS",
  "api_key_env": "AEGIS_LLAMACPP_API_KEY",
  "ca_certificate": "/etc/aegis/certificates/model-root-ca.pem",
  "openai_token_parameter": "max_tokens",
  "structured_output": true
}
```

The CA file must be a regular PEM file readable by the privileged actuator, no more than 512 KiB and 64 certificates. The actuator passes only bounded public certificate bytes over the existing worker input; the worker does not need access to private controller directories. This also supports CA material restored under the protected state directory. The setting adds trust anchors; it does not configure a client certificate or mutual TLS. Private CA signing keys are never needed by the inference client.

Cleartext HTTP requires `"allow_insecure_http": true`. It is restricted to loopback, IPv4 private ranges, and IPv6 unique-local addresses. Link-local/cloud-metadata, unspecified, multicast, and public cleartext destinations are rejected. For a hostname, every returned address must be private or loopback; the validated addresses are pinned for that request. HTTP still exposes the prompt, response, and any credential to a party able to observe or modify that connection. Use it only where that trust is deliberate.

The client does not follow redirects or use ambient proxy environment variables. Base URLs cannot contain user information, passwords, query parameters, or fragments. HTTPS endpoint selection remains an administrator decision; there is no separate provider egress allowlist.

### Credential environment

`api_key_env` stores an uppercase environment variable **name**, never its value. Native Anthropic and Gemini configurations require it. Ollama and compatible endpoints may omit it if the endpoint allows unauthenticated access.

The variable must exist in the environment of the long-running actuator (`serve` in the lab), or in the private credential file populated by configuration restore. Changing a variable in another shell after startup does not update the server. A worker receives only its selected model credential, not the server's other environment variables. Names that control loaders, proxies, TLS stores, shells, or runtimes are rejected.

For a Bash development session, read a credential without putting the value in command history, then start the service from that shell:

```bash
IFS= read -r -s -p 'OpenAI API key: ' AEGIS_OPENAI_API_KEY
printf '\n'
export AEGIS_OPENAI_API_KEY
aegis serve --state-dir "$PWD/.state" --listen 127.0.0.1:8088
```

Use the appropriate variable name for the configured provider. This example assumes `aegis` is installed or its build directory is on `PATH`, and the state directory has already been initialized. A local Ollama service without authentication needs no credential variable.

The appliance supervisor inherits its trusted startup environment. It does not automatically load a provider `.env` file or an encrypted vault. Configuration backup captures only configured provider secrets, and restore places them in a private `provider-secrets.json` file; the actuator reads that selected secret and passes it to the worker without changing its own process environment. A provider JSON save alone does not provision a credential. Credential rotation requires updating the applicable private source and using the supported service lifecycle.

Secrets exist in the parent and selected worker process memory/environment. Root access remains trusted. Provider errors exposed by the worker are sanitized categories; remote error bodies, transport diagnostics, and credentials are withheld. The current implementation is not an encrypted secret store.

### Structured output and token fields

`structured_output` defaults to `true`. Each adapter requests a single JSON object matching the action schema using its native format mechanism. If an otherwise compatible model endpoint does not support native schema output, set this field to `false`. Local strict JSON parsing and broker validation remain mandatory either way.

For `openai_compatible`, select `openai_token_parameter` according to the endpoint/model contract:

- `max_tokens` is the default and is used by the llama.cpp example.
- `max_completion_tokens` is used by the OpenAI and Azure examples.

AEGIS sends only the selected field. A rejected field is a configuration/compatibility error; the client does not silently change the request or choose another provider. `max_output_tokens` supplies that field's value. Other adapters map the value to their own token limit field.

| Provider setting | Default | Accepted range |
| --- | --- | --- |
| `timeout_seconds` | 30 | 1–120 seconds |
| `max_response_bytes` | 131,072 | 1,024–1,048,576 bytes |
| `max_evidence_items` | 64 | 1–128 records |
| `max_output_tokens` | 2,048 | 128–8,192 tokens |

The complete encoded provider request is limited to 256 KiB; the serialized policy/evidence/schema context is limited to 128 KiB before envelope encoding. A valid configuration can still exceed a request budget if the policy or selected evidence is too large; that request fails without an accepted action.

## 4. Run a lab and register a provider

The following commands use a local lab server, `curl`, and `jq` on an operator workstation. Lab mode compiles and records decisions without changing the host firewall. Live appliance deployment is covered separately in [APPLIANCE.md](APPLIANCE.md).

On the appliance, HTTPS management starts automatically. Sign in at the VGA login prompt or web console as `admin` / `aegis` on fresh state. Existing saved credentials remain in use after reboot. `aegis-console-info` reports the effective management address and certificate fingerprint; its explicit token option shows the separate automation credential when needed. NIC0 is WAN and NIC1 is LAN, with a single NIC treated as LAN. LAN uses a valid DHCP lease or 192.168.0.1/24 fallback. Web management is LAN-only unless explicitly changed in Interfaces settings. Provider reachability depends on the effective network and routing. The commands below start a development lab service and are not required to enable the appliance web console.

Start the server in one terminal:

```bash
aegis init --state-dir "$PWD/.state"
aegis serve --state-dir "$PWD/.state" --listen 127.0.0.1:8088
```

In a second Bash terminal at the same project directory, create a private header file so the bearer value is not placed in `curl`'s argument list:

```bash
umask 077
AEGIS_STATE="$PWD/.state"
AEGIS_API='http://127.0.0.1:8088'
AEGIS_AUTH=$(mktemp)
trap 'rm -f "$AEGIS_AUTH"' EXIT
printf 'Authorization: Bearer %s\n' "$(cat "$AEGIS_STATE/token")" > "$AEGIS_AUTH"

aegis_api() {
  curl --fail-with-body --silent --show-error \
    --header "@$AEGIS_AUTH" "$@"
}

aegis_api "$AEGIS_API/api/status" | jq .
```

For remote management, use HTTPS and validate the management certificate with the appropriate trusted CA. The CLI refuses a non-loopback management listener without `--tls-cert` and `--tls-key`. Model-server trust and management-server trust are separate settings.

Select the Ollama example and supply the identifier of a model already installed on your model service:

```bash
read -r -p 'Installed Ollama model ID: ' AEGIS_MODEL
jq --arg model "$AEGIS_MODEL" '[.[0] | .model = $model]' \
  config/providers.example.json > providers.local.json

aegis_api "$AEGIS_API/api/snapshot" > snapshot.current.json
jq --slurpfile providers providers.local.json \
  '{expected_generation: .generation, providers: $providers[0]}' \
  snapshot.current.json > providers.request.json

aegis_api --request PUT --header 'Content-Type: application/json' \
  --data-binary @providers.request.json "$AEGIS_API/api/providers" | jq .
```

`PUT /api/providers` replaces the full provider list, with a maximum of eight unique IDs. It requires the current snapshot `generation` to avoid overwriting concurrent changes. If it reports a generation conflict, reload the snapshot and rebuild the request. A successful save validates configuration; it does not establish connectivity or qualify the model.

To switch to Assist, stage a revision-checked policy update:

```bash
aegis_api "$AEGIS_API/api/policy" > policy.current.json
jq '{expected_revision: .revision, policy: (. | .ai.mode = "assist")}' \
  policy.current.json > policy.assist.request.json

aegis_api --request PUT --header 'Content-Type: application/json' \
  --data-binary @policy.assist.request.json "$AEGIS_API/api/policy" \
  > policy.staged.json
cat policy.staged.json
```

After checking the staged result and continued management access, confirm within 90 seconds:

```bash
jq '{id: .commit_id}' policy.staged.json > policy.confirm.request.json
aegis_api --request POST --header 'Content-Type: application/json' \
  --data-binary @policy.confirm.request.json "$AEGIS_API/api/policy/confirm" | jq .
```

Unconfirmed changes roll back on expiry or controller restart. Pending policy changes prevent action acceptance until they are confirmed or rolled back. Do not edit `state.json` under a running server; an OS file lock permits one cooperating writer and the authenticated API is the supported live mutation path.

## 5. Supply evidence, analyze, and review

The controller does not invent telemetry. `aegis serve --eve-file /absolute/path/to/eve.json` enables a bounded Suricata EVE tail, polled every two seconds. `aegis ingest-eve --state-dir PATH --file PATH` is an offline import command and requires the state writer to be stopped; these records retain their original event times but are labeled `operator_import`. API imports also retain operator provenance. Imported observations cannot authorize a live appliance action, including explicitly activated model proposals. Automatic live analysis selects eligible native observations before ranking and limiting them. Lab protocol exercises remain available without host enforcement.

The supplied appliance supervisor passes `--eve-file /var/log/suricata/eve.json`; the appliance's configured Suricata sensor and reviewed local rules must produce that file. When UTM is enabled, a separate one-second intake consumes bounded structured antivirus findings. Scanner outages and incomplete scans are operational results, not malware evidence against a client. Enabling a provider alone does not start a sensor or install signatures. An absent EVE file remains visible as absent telemetry. See [APPLIANCE.md](APPLIANCE.md) for the sensor startup requirements.

Each EVE poll reads at most 128 KiB and submits at most 64 records. When that batch is full, more severe and more recent observations take priority over lower-priority records. Individual lines are limited to 64 KiB. A growing file backlog can delay observations until they are too old for action; a configured file path is not proof that a sensor is operating or that ingestion is keeping up.

`GET /api/status` includes transient `telemetry` health for the current process:

| Field | Meaning |
| --- | --- |
| `configured` | The configured EVE tail has reported a poll. |
| `file_present` | The configured path existed at the last poll; check errors to establish whether it was readable and valid. |
| `last_poll_at` | Controller time of the last reported poll attempt. |
| `last_source_event_at` | Latest source-event timestamp observed in a successfully ingested tail batch; zero until one exists. |
| `backlog_bytes` | Bytes remaining beyond the reader's current file offset at its last observation. |
| `rejected_or_limited_records` | Cumulative rejected, evicted, limited, or failed-ingestion records reported by this tail in the current process. |
| `last_error` | Most recent poll/ingestion error, or `null` after a successful poll. |

These counters reset with the controller process and are not durable sensor attestations. Offline imports and arbitrary API evidence do not by themselves prove a live EVE tail is healthy. Inspect `telemetry` alongside the actual evidence and action audit when diagnosing a quiet or overloaded sensor.

EVE source timestamps are preserved. Alert severities 1 and 2 map to AEGIS severities 9 and 7; other alert severities map to 4. DNS, flow, TLS, and anomaly records can provide context, but lower-severity context does not satisfy a higher action threshold. The broker also accepts bounded evidence through the authenticated API. That endpoint is an administrator capability, not an authenticated sensor-enrollment protocol.

The default action policy allows the `lan` zone, requires two distinct qualifying observations at severity 7 or higher, uses a five-minute evidence age limit, limits action duration to 15 minutes, and permits at most 128 active actions. Router addresses and configured protected networks cannot be action targets. Repeated identical observations with different IDs do not manufacture independent corroboration.

Once fresh evidence exists, request a proposal:

```bash
aegis_api --request POST --header 'Content-Type: application/json' \
  --data '{"provider_id":"local-ollama","auto_apply":false}' \
  "$AEGIS_API/api/ai/analyze" | jq .

aegis_api "$AEGIS_API/api/snapshot" \
  | jq '{proposals, active_actions, evidence}'
```

The analysis result identifies the controller-minted action ID and its status. Review `proposal.reason`, the referenced evidence, target, zone, duration, and broker explanation. A `proposed` result can be explicitly activated:

```bash
read -r -p 'Reviewed proposal ID to activate: ' AEGIS_ACTION_ID
aegis_api --request POST \
  "$AEGIS_API/api/actions/$AEGIS_ACTION_ID/activate" | jq .
```

`active` is a controller state, not proof of live packet enforcement. In lab mode, the returned `live_enforcement` remains `false`. Real actuation requires the separately deployed dedicated appliance and its explicit `--apply` startup path.

The model's enforceable action vocabulary is limited to:

- `block_host`: temporarily drop forwarded traffic to and from an observed host in the authorized zone and its explicit-proxy input/output paths when UTM is enabled.
- `block_destination`: temporarily drop forwarded traffic between the authorized source zone and an observed destination IP, with source-scoped proxy restrictions and a current containment check before releasing a held inspected object. The effect covers that zone's traffic to the destination, not just the original source host. Spliced tunnels and already released bytes remain outside the held-object guarantee.

Targets are exact IPv4/IPv6 addresses, never subnets. These actions do not isolate traffic that stays within a switched LAN and does not traverse the router. They do not modify router management access. The model can return `abstain`, which becomes an explicit no-action result.

Before accepting a returned model proposal, the broker checks the provider still exists with the same configuration, the exact current policy revision, permitted action and zone, protected targets, duration and active-action budgets, fresh matching evidence, false-positive suppression, freeze state, and pending policy state. Queued proposals are checked again on explicit activation. Removing a provider invalidates an in-flight return; it does not retroactively erase already queued proposals or active actions.

## 6. Budgets, correction, and recovery

There is a persisted rolling budget of **60 reserved model requests per hour for the controller, shared by all providers**. Manual and scheduled requests share that budget. A reservation that subsequently fails authentication, transport, parsing, or model processing still consumes its slot. This is a request cap, not a monetary spending guarantee. There is no retry fallback after an error, and unchanged evidence is not repeatedly scheduled after a failed attempt. An operator can request a fresh explicit attempt within the remaining budget.

Freeze new defensive actions and scheduled inference:

```bash
aegis_api --request POST --header 'Content-Type: application/json' \
  --data '{"frozen":true}' "$AEGIS_API/api/autonomy/freeze" | jq .
```

Freeze also blocks explicit action activation. It does not remove existing temporary actions, stop their expiry, disable manual policy editing, or prohibit a deliberately requested manual model query; any returned action still fails the freeze check. To reverse an existing action, withdraw its specific ID:

```bash
aegis_api --request POST \
  "$AEGIS_API/api/actions/$AEGIS_ACTION_ID/withdraw" | jq .
```

An operator can mark a false positive instead:

```bash
aegis_api --request POST --header 'Content-Type: application/json' \
  --data '{"label":"false_positive","note":"Verified legitimate traffic; temporary block was incorrect."}' \
  "$AEGIS_API/api/actions/$AEGIS_ACTION_ID/feedback" | jq .
```

False-positive feedback withdraws that action and suppresses the same action/target/zone tuple for 24 hours while the feedback record is retained. Action feedback retention is bounded to the newest 128 records. Separate persistent pattern memory correlates native signatures with operator outcomes; it supplies bounded learned context to configured providers and local adaptive responses. Two disjoint confirmed incidents are needed to establish a verified response. Each retained pattern holds at most 64 incident receipts and 128 unique observation hashes. Repeated, overlapping, subset or superset observations cannot gain independent credit, and a full ledger refuses new credit without evicting consumed observations from that retained pattern. Legacy labels remain visible but cannot supply verified response authority without receipts. Only eligible `proposed`, `active` or `expired` proposal records can add positive learning; rejected or unsupported proposals cannot promote an action preference.

Pattern storage itself is bounded separately. `pattern_limit` defaults to 256 and accepts 1–512; when a new pattern needs room, the oldest pattern is evicted. The default retention window is seven days, configurable from one hour to 30 days. Fresh native observation intake prunes expired patterns while preserving an active suppression window, subject to the overall capacity limit. Receipt nonrotation therefore applies while a pattern remains retained, not forever. Providers receive at most 32 relevant pattern summaries, including unverified outcome metadata; a preferred action is exposed only when its receipt-backed verification succeeds.

False-positive pattern feedback removes the preferred response and suppresses that pattern for 24 hours while retained. Expiry of that timer does not automatically restore a preferred action: verification also requires no retained rejected incident. Fresh qualifying native evidence is still required for another live action. Encrypted restore preserves pattern memory and secrets while clearing transient observations and expiring historical active/pending proposals. These mechanisms do not fine-tune model weights, generate executable patches, prove causality or establish that every new exploit will be detected. See [IMPLEMENTATION-0.6.md](IMPLEMENTATION-0.6.md) for the integrated response path and its limits.

Temporary nftables set entries have kernel timeouts; the controller also performs expiry maintenance every second. Model unavailability does not stop that maintenance. A crashed controller's existing kernel firewall remains installed, while kernel timeouts continue to expire temporary set elements. The ICAP release check also compares each constraint's expiry with the current clock. Squid's generated HTTP ACLs have no native expiry, however: if actuator reconciliation is unavailable, a stale restrictive ACL can remain until reconciliation resumes. Kernel expiry is therefore not a guarantee that every proxy path becomes allowed at the same instant. Review the current state after recovery.

Audit entries are hash-linked and verified when opened. The current log rotates after exceeding approximately 8 MiB; only `audit.jsonl` and one `audit.previous.jsonl` are retained. The chain restarts at each rotation. `/api/audit` exposes the latest 100 records in the current log. Optional TLS remote audit forwarding is configured through operational services; the receiver and durable retention remain operator responsibilities. Neither a local hash chain nor forwarding is an independent tamper-proof anchor. Audit/persistence failures can pause mutations and require console recovery rather than another model request.

## 7. Verification and release limits

The provider subset can be run without real provider accounts:

```bash
cargo test --locked --test ai_providers --test ai_tls --test ai_runtime --no-fail-fast
```

For the 0.2 controller, all 23 tests in this subset passed: 15 provider tests, three actual-server runtime tests, and five TLS tests. The TLS suite includes an encrypted configuration restore followed by an actual worker request using the restored private CA and selected provider credential; it also rejects path-based worker CA input and private-key material supplied as a CA.

The suite exercises local HTTP protocol fixtures for all four adapters, credential/header handling, strict output rejection, bounded responses and deadlines, redirect rejection, real TLS handshakes with a private test CA, hostname mismatch rejection, and actual-server races during provider removal and freeze. A separate regression holds a scheduled model response open, appends synthetic Suricata EVE alerts, and requires the local playbook action before releasing the model. This exercises the independent response timer and live EVE health reporting without claiming production latency. The runtime tests launch a separate worker and observe a nonroot identity, zero effective/permitted/ambient capabilities, and `NoNewPrivs=1` on the Linux test host.

The certificates and private key under `tests/ai_test_*` are public test fixtures. Never deploy them as appliance or provider credentials. These tests do **not** verify a real provider account, a real model's defensive judgment, billing, rate limits imposed by a vendor, false-positive rates, adversarial model robustness, or production throughput. A root-to-UID-65532 guest test is a separate appliance validation step; the nonroot host tests alone do not establish it.

Before enabling autonomous enforcement on a real network, model/account compatibility and the intended sensor, rule set, hardware, and recovery path still require qualification. The supported milestone is bounded inference and policy enforcement, with explicit operator control and honest failure states.

The separate actual Ollama/llama.cpp pilot, including retained model-quality failures, is described in [PROVIDER-QUALIFICATION.md](PROVIDER-QUALIFICATION.md). The complete release evidence and its exact binary/image identities are in [VALIDATION.md](VALIDATION.md).

## Labeled qualification in 0.3

Use **Qualification → Run reference check** to test the evaluator with its answer-key fixtures. **Evaluate a provider** instead sends independent synthetic cases to the selected real endpoint. Provider requests use the shared durable 60-per-hour budget and one-inference gate, stop within a 300-second run budget, and can be cancelled. The selected provider may charge for those requests. Neither workflow changes the live operating mode, evidence, proposals or active actions.

Download the **evaluated corpus** to reproduce a retained report. **Current labeled corpus** generates current reference timestamps and normally has a different hash. Saved-response replay is marked as supplied data; it is not evidence that a model was contacted. Reports separately expose cancelled/unrun cases, unresolved decisions and all actionable misses so abstaining on every case cannot appear as successful detection. See [QUALIFICATION.md](QUALIFICATION.md), [SENSOR-HEALTH.md](SENSOR-HEALTH.md) and the exact new results in [VALIDATION.md](VALIDATION.md). The older 0.2 provider pilot above remains historical.
