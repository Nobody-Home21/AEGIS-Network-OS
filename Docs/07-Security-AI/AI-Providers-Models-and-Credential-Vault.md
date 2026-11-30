# AI providers: discovery, connection tests, safe saving and credentials

## Supported providers

The current source implements provider kinds `ollama`, `copilot_studio`, `openai_compatible`, `anthropic` and `gemini`. `openai_compatible` also serves appropriate compatible endpoints such as local llama.cpp and supported hosted services. Model IDs are **editable**: the GUI's built-in model catalog is a convenience, not a mandatory hardcoded list.

`GET /api/providers/catalog` explicitly identifies **not yet implemented** capabilities including native Amazon Bedrock authentication, automatic Entra token refresh, delegated Microsoft 365 Copilot chat, GitHub Copilot SDK, and Microsoft Security Copilot sessions. The source does not claim automatic failover between providers.

## GUI configuration

1. Go to **AI providers** > Add/Edit provider.
2. Choose task (`network`, `malware`, `behavior`, default/manual as supported), provider kind, API base URL, unique provider ID, timeout and output limit.
3. Supply an **uppercase credential reference**, e.g. `AEGIS_GEMINI_API_KEY`, **not the secret key** in the reference field. The separate API-key input is write-only.
4. Click **Discover models**. If discovery is unsupported or fails, leave the editable Model ID field available and enter the correct provider model identifier manually. A discovery failure is not proof that the endpoint has no models.
5. Click **Test connection**. The test runs in a restricted worker with no incident evidence. Any subsequent edit invalidates the previous verification state.
6. Click **Save verified provider**. If verification was skipped/failed and a permitted override exists, it must be explicitly identified as an **unverified override**. Confirm provider readback after saving.
7. Refresh and sign in again to confirm persistence; run a legitimate provider request separately.

## Example provider definitions

```json
[
  {"id":"local-ollama","kind":"ollama","base_url":"http://127.0.0.1:11434","model":"SET_REAL_MODEL_ID","allow_insecure_http":true,"timeout_seconds":30,"structured_output":true},
  {"id":"enterprise-compatible","kind":"openai_compatible","base_url":"https://models.example.internal/v1","model":"SET_REAL_MODEL_ID","api_key_env":"AEGIS_MODEL_API_KEY","openai_token_parameter":"max_tokens"},
  {"id":"gemini-managed","kind":"gemini","base_url":"https://generativelanguage.googleapis.com/v1beta","model":"SET_REAL_MODEL_ID","api_key_env":"AEGIS_GEMINI_API_KEY"}
]
```

These examples show **partial `ProviderConfig` entries**; the Rust deserializer supplies some optional defaults, but validation still checks URL, kind, credential reference, task ownership and compatible model/response sizes. `allow_insecure_http` is only appropriate for controlled local endpoints, not external API URLs.

## Native credential CLI

```sh
sudo aegis provider-credentials status
sudo -v
read -rsp 'Secret: ' MODEL_KEY; printf '\n'
printf '%s' "$MODEL_KEY" | sudo aegis provider-credentials store \
  --reference AEGIS_MODEL_API_KEY --stdin
unset MODEL_KEY
sudo aegis provider-credentials status
```

Never put the API secret in the browser URL, source JSON, a query string, or the `api_key_env` field. Source UX7 includes a fix for the browser form `id` collision that previously blocked **Save verified provider**; if this button is inert on a deployed device, verify the image includes the UX7 embedded `web/app.js` (not a cached UX6 asset).

## API contracts

- `GET /api/providers/catalog`: capabilities and curated examples, not a provider-account model list.
- `POST /api/providers/probe`: `{provider,mode:"list"|"test",credential?}`; isolated model discovery/test.
- `PUT /api/providers`: `{providers,expected_generation}`; **no raw credential** in provider list.
- `GET /api/providers/credentials`: metadata only.
- Credential vault write routes are separate authenticated operations with expected credential revision/generation.

See `03-Administration/Authenticated-API.md` for safe token use. The built-in editor limits configured providers to eight and enforces unique IDs; errors or concurrent revisions require a refresh instead of silent overwrite.

---

**UX7 implementation references:** `src/ai.rs`, `src/routing.rs`, `src/provider_credentials.rs`, `src/server.rs`, `web/app.js`, `README-M38-UX7.md`.
