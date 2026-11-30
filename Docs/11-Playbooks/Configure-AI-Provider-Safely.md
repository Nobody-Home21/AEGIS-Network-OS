# Example: configure, verify and persist an AI provider

## Goal

Configure an HTTPS AI provider without putting credentials into URLs and verify the saved configuration survives a browser refresh.

### GUI process

1. **AI providers** -> Add. Choose `gemini`, `anthropic`, or `openai_compatible` as the actual endpoint requires.
2. Enter the appropriate **API prefix** (`/v1beta` for Gemini, `/v1` for compatible/Anthropic), a unique ID and an editable model ID.
3. Put `AEGIS_PROVIDER_API_KEY` (example) into **Credential reference**, and enter the *actual secret only* in the protected write-only field.
4. Choose **Discover models**; if unavailable, manually enter the provider's real model ID.
5. Press **Test connection** and inspect the exact returned error or success. Editing any field revokes the previous verification result.
6. Press **Save verified provider**. If the provider list saved but the vault failed, inspect the readback before retrying.
7. Refresh/relogin; check the provider remains and perform a supervised real analysis to verify the path.

### CLI credential preprovision

```sh
sudo aegis provider-credentials status
sudo -v
read -rsp 'Provider key: ' KEY; printf '\n'
printf '%s' "$KEY" | sudo aegis provider-credentials store \
  --reference AEGIS_PROVIDER_API_KEY --stdin
unset KEY
```

### Debug if Save does not work

Ensure the installed embedded frontend is UX7 (its `form.getAttribute('id')` dispatch fix is necessary). Observe browser validation errors, API rejections, current provider generation and any partial credential-vault result. Do not paste API keys, query strings or bearer tokens into a support ticket.

---

**UX7 implementation references:** `README-M38-UX7.md`, `src/ai.rs`, `web/app.js`, `src/provider_credentials.rs`.
