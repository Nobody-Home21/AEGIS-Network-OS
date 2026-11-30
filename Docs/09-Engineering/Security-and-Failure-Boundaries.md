# Security architecture, privilege separation and fail-closed behavior

## Threat model summary

AEGIS accepts hostile network traffic, IDS evidence, DNS responses and potentially untrusted AI-provider output. Privileged mutation must remain restricted to fixed typed operations, authenticated sessions, bounded payload sizes, resource limits and precise kernel objects owned by AEGIS.

### Web and native control

- Browser frontend runs under a dedicated unprivileged UID/GID, drops saved/effective identity and capabilities, and proxies `/api/*` to a root-owned control endpoint.
- API query strings are rejected. Browser-origin checks and `application/json` requirements constrain mutation routes.
- Session Bearer tokens are kept in memory and expire; default credentials must be rotated.
- The RouterOS-style CLI requires a root-owned management session and cannot execute arbitrary shell operators or model-provided commands.

### Storage and credentials

- Provider `api_key_env` is a reference, not the credential. Actual provider keys are stored through the private vault and returned as metadata only.
- Backup artifacts can contain credentials, CA/private keys, SSH identity and historical states; protect them as secrets even after encryption.
- A/B preserve verifies disk, schema and saved config identity before changing boot selection. Older incompatible states fail closed.

### Network/firewall ownership

- Network edits are revisioned and staged with validation and time-bounded confirmation.
- Firewall compiler and routing modules must not adopt unrelated nftables/kernel routes by name alone; ownership journals and exact readback are important.
- DHCP Release signals target verified `udhcpc` process identity, not arbitrary process IDs.
- Temporary policy expiry must not weaken a previously active admin ACL when a real store lock conflicts.

### AI and UTM

- Model discovery/test and inference run in restricted workers. Remote model response text cannot become root code.
- UTM requires typed listeners, bounded scanning, signature readiness and verified TLS trust. Unsupported cache + mandatory scan combinations are refused.
- IPS observed health and enforcement intent are distinct; fail-open/fail-closed choices must be tested on an actual packet path.

## Security review checklist

1. Rotate initial admin password, verify HTTPS cert, and restrict management to trusted LAN.
2. Confirm no secrets are present in URLs, logs, saved provider descriptions, source JSON or test screenshots.
3. Check ownership/perms of `/var/lib/aegis/controller`, control socket, audit and vault directories.
4. Test malformed/oversized API request rejection, replay and stale revisions, provider probe timeouts, disconnected frontend and unexpected service processes.
5. Validate negative firewall tests, UTM timeout behavior and recovery of previous ACLs.
6. Obtain external backup/recovery evidence before upgrade or certificate rotation.

## What this document does not certify

No claim of formal penetration-test completion, FIPS validation, hardware TPM attestation, universal zero-day malware prevention or complete external provider trust is made. Production qualification must be performed for the exact compiled artifact and supported target hardware.

---

**UX7 implementation references:** `src/frontend.rs`, `src/control.rs`, `src/auth.rs`, `src/utm.rs`, `src/network.rs`, `src/worker.rs`.
