# First boot, authentication and initial access

## Console and Web UI

After boot, inspect the local console for the detected management address and the Web console URL. The appliance Web service uses HTTPS on its configured management address and port; a typical default is `https://192.168.50.1:8443`, but the actual address may come from DHCP. Verify the certificate rather than bypassing TLS checks on an internet-exposed network.

The source creates an initial **`admin` / `aegis`** credential when no administrator password hash is stored. **Change it immediately.** The browser's session token is held in memory (not a durable personal access token) and subject to a one-hour maximum and 15-minute idle timeout in the current source. Password rotation invalidates existing sessions; save no credential in screenshots or URLs.

## First-use checklist

1. Attach a local console or VM console and observe the assigned IP address.
2. Connect a management PC to the intended LAN, not an untrusted WAN.
3. Browse to the appliance URL; verify the expected certificate fingerprint/trust chain.
4. Sign in as `admin` with the initial password only if no password was previously created.
5. Use the System/Web access credential action to rotate the administrator password; verify fresh login and saved console access.
6. Open **System > First-time setup**, select physical WAN/LAN interfaces and follow staged steps.
7. Confirm the new network, firewall and service changes separately, then validate from a second LAN client.
8. Record backup/recovery methods and management scope in your change log.

## CLI health check

```sh
sudo aegis cli --execute '/system/health print'
sudo aegis cli --execute '/interface print'
sudo aegis cli --execute '/system/resource print'
```

The RouterOS-style CLI requires a root-owned console/management session and the local control socket. Do not confuse the system shell with `aegis cli` commands: `/interface print` works *inside* `aegis cli`, while a Linux shell needs `aegis cli --execute '/interface print'`.

## Login failures

- Wrong initial password: the appliance may already have a persisted `console-password.hash` from an earlier installation. Do not erase the disk to reset a forgotten credential.
- API `401`: expired/revoked session; login again and confirm that changes were not left pending.
- Browser cert warning: validate expected certificate/CA; use HTTPS with trusted certificate provisioning rather than `curl -k` for automation.
- Page works but saving does nothing: ensure the exact UX7 Web JS was rebuilt into the image. UX7 fixes the form `id` name collision that affected the AI provider editor.

The default password should never be used on a network-reachable production installation.

---

**UX7 implementation references:** `src/auth.rs`, `src/main.rs`, `src/frontend.rs`, `web/app.js`, `README-M38-UX7.md`.
