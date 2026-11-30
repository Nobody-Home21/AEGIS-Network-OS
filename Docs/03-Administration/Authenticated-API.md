# Authenticated JSON API for advanced configuration

## Scope

The HTTPS UI's unprivileged frontend forwards supported `/api/*` operations to the local actuator. Query strings are refused, a supported route and method are required, non-GET mutations require `Content-Type: application/json`, and browser-origin security checks apply. Authentication is a short-lived **Bearer** session, not an API key you should persist to disk.

Use this mechanism only on a protected management interface and with the correct TLS CA. **Do not use `-k` or put provider secrets in query parameters.** A local CLI with supported operations is simpler and safer where available.

## Obtain a session (Linux management workstation)

The following example uses `jq` and asks interactively for the administrator password. Replace `BASE` and the `--cacert` path with the current appliance URL and your trusted root/issuer certificate.

```sh
umask 077
BASE='https://192.168.50.1:8443'
CA='/secure/aegis-ca.pem'
read -rsp 'AEGIS admin password: ' ADMIN_PASSWORD; printf '\n'
TOKEN=$(jq -nc --arg u admin --arg p "$ADMIN_PASSWORD" \
  '{username:$u,password:$p}' |
  curl -fsS --cacert "$CA" -H 'Content-Type: application/json' \
  --data-binary @- "$BASE/api/auth/login" | jq -r .token)
unset ADMIN_PASSWORD
# Read-only example:
curl -fsS --cacert "$CA" -H "Authorization: Bearer $TOKEN" \
  "$BASE/api/network" | jq '{revision:.config.revision,pending:.pending}'
```

Never use an environment containing `set -x`, globally exported passwords, shared shell history or a captured screen for this example. Re-authenticate after the service resets or the session expires.

## Read snapshots

```sh
curl -fsS --cacert "$CA" -H "Authorization: Bearer $TOKEN" "$BASE/api/snapshot" | jq .
curl -fsS --cacert "$CA" -H "Authorization: Bearer $TOKEN" "$BASE/api/policy" | jq .
curl -fsS --cacert "$CA" -H "Authorization: Bearer $TOKEN" "$BASE/api/services" | jq .
curl -fsS --cacert "$CA" -H "Authorization: Bearer $TOKEN" "$BASE/api/dashboard" | jq .
```

## Safely stage and confirm a network change

`PUT /api/network` expects `{expected_revision,config}` with the **full** validated `NetworkConfig`. Preserve all fields, change only the desired field, and confirm only after management survives.

```sh
curl -fsS --cacert "$CA" -H "Authorization: Bearer $TOKEN" \
  "$BASE/api/network" | jq '.config' > /tmp/network-current.json
# Example label change, replace <ID> with the exact stable interface ID.
jq --arg id '<ID>' '(.interfaces[] | select(.id==$id) | .label)="ISP A"' \
  /tmp/network-current.json > /tmp/network-next.json
jq -n --slurpfile c /tmp/network-next.json \
  '{expected_revision:$c[0].revision,config:$c[0]}' > /tmp/network-request.json
curl -fsS --cacert "$CA" -X PUT \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data-binary @/tmp/network-request.json "$BASE/api/network" | jq .
# Read /api/network.pending to obtain the returned ID. Confirm only after test:
curl -fsS --cacert "$CA" -X POST \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data '{"id":"<PENDING-ID>"}' "$BASE/api/network/confirm" | jq .
# Alternative, with no other pending action:
# POST /api/network/rollback with body {}
```

Do not keep temporary configuration files in world-readable `/tmp` on a shared workstation; use a private directory with `umask 077` and remove them when finished.

## Safely stage and confirm a policy change

`GET /api/policy` returns a typed policy object. `PUT /api/policy` requires `{expected_revision,policy}`. `POST /api/policy/confirm` uses `{id}`. A network transaction cannot be confirmed by the policy route, or vice versa. Concurrent edits require reading a fresh revision.

## GUI-only feature examples over API

| Task | Supported API | Request shape or caveat |
|---|---|---|
| Renew/Release DHCP client | `POST /api/network/dhcp-client/action` | `{"interface_id":"<ID>","action":"renew"}` or `release` |
| DNS and DHCPv4 | `PUT /api/services` | `expected_revision,dns,dhcpv4_enabled,dhcp,dhcp_reservations` |
| Operational services | `PUT /api/advanced` | `expected_revision,config` (full typed `AdvancedConfig`) |
| Intrusion inspection | `PUT /api/inspection` | `expected_revision,ips` |
| AI provider definitions | `PUT /api/providers` | `providers,expected_generation`; no secret value in provider JSON |
| AI discovery/test | `POST /api/providers/probe` | `provider,mode:"list"|"test", credential?` (write-only request input) |
| View credential metadata | `GET /api/providers/credentials` | Metadata only; never secret bytes |
| Status, connections, audit | `GET /api/status`, `/connections`, `/audit` | Observation; require session as routed |

These endpoints accept **strict Rust deserialization**. Unknown or malformed fields are not an invitation to bypass validation. For complete schemas consult `09-Engineering/Configuration-Schema.md` and exact route metadata in `10-Reference/REST-API-Endpoint-Index.md`.

## Session close

```sh
curl -fsS --cacert "$CA" -X POST \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data '{}' "$BASE/api/auth/logout" >/dev/null
unset TOKEN
```

---

**UX7 implementation references:** `src/frontend.rs`, `src/server.rs`, `src/control.rs`, `src/origin.rs`, `web/app.js`.
