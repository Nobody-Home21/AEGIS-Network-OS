# Troubleshooting: symptom-to-check decision trees

## Cannot access HTTPS Web UI

1. On console inspect assigned LAN/WAN address; confirm management allowed interface and source subnet.
2. Verify actual HTTPS port and TLS SAN/trust chain; typical source default is `8443`.
3. Check frontend and actuator service health, control socket and authentication state.
4. If immediately logged out, inspect token expiry/401, browser origin and whether the correct UX7 UI is loaded.
5. If after a network change, inspect pending network ID and rollback deadline; use local console as needed.

```sh
sudo aegis cli --execute '/system/health print'
ip -brief address
ss -lnt         # if present; read-only observation
```

## Provider Save button appears inert

UX7 corrected `HTMLFormElement.id` shadowing by an input named `id`. Check that the actual installed image has UX7 embedded `web/app.js`, not merely an updated source directory; inspect browser console for validation errors. Click Test connection again after editing provider fields. Provider write can partially succeed if credential-vault persistence or subsequent refresh fails; **read back the provider list before retrying** to avoid a duplicate.

## DHCP client has address but no internet

Check physical carrier, default gateway, route table, DNS, firewall forward and NAT. `udhcpc` acquired an address is not proof of L3 reachability. If Release was used, Renew is required before reboot; avoid releasing the management WAN from a remote session.

## Installed OS cannot boot

Confirm ISO is removed, correct VM firmware/disk boot order, EFI or BIOS bootloader files and A/B slot integrity. Verify the state's AEGIS labels and installation receipt. Do not choose ERASE while troubleshooting a preservation failure.

## Wrong or missing routes after SD-WAN change

Check each static WAN source/gateway, probe endpoints, table number, link carrier, confirmed transaction, and actual supported policy. Different ISP public IPs will break preexisting NAT sessions on loss; new-session failover is the intended baseline. Wizard Fail-over is weighted, not strict standby.

## DNS failures

Determine whether router-local DNS client or LAN DNS service is enabled. Compare configured upstream mode with `dhcp_use_peer_dns`, test IP connectivity separately, check trust/time if DNSSEC enabled. DHCP advertised DNS IP need not be the same as upstream resolver IP.

## UTM/IPS path stops traffic

Inspect antivirus signature readiness, proxy/ICAP process, TLS interception CA and splice exceptions, timeout/size/resource limits and actual IPS fail-open/fail-closed configuration. Avoid bypassing all security controls blindly; use a controlled rollback and isolate affected clients.

## General build failure

- Error before Rust compilation: source hash, builder preflight or Python test.
- Rust `E0004`: nonexhaustive test match; use a matching released source/builder, not an ad hoc syntax override.
- UTM `WouldBlock`: bounded lock contention tests should distinguish an actual conflict from spurious test setup failure.
- ISO proof failure: inspect Buildroot post-image logs, missing helper tools, root image SHA and BIOS/UEFI test artifact.

See `09-Engineering/Validation-and-Test-Matrix.md` and `08-Operations/Failure-Recovery-Runbook.md`.

---

**UX7 implementation references:** `src/server.rs`, `src/auth.rs`, `src/network.rs`, `src/utm.rs`, `README-M38-UX7.md`.
