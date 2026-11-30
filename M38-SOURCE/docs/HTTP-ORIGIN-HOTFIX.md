# AEGIS 0.3.1 HTTP origin hotfix

Release **0.3.1**, monotonic release sequence **301**, corrects the `Cross-origin requests are not permitted` error for legitimate same-origin HTTP/2 management requests. It changes origin handling in the lab server and the appliance's unprivileged web frontend. The source suite, final release-binary checks and both final image audits pass. Each final ISO also passes **26 appliance checks and all 57 verified-TLS protocol checks** through its actual unprivileged web frontend and privileged actuator. The final-image runs use the default BIOS entry, two NICs and diskless QEMU with serial disabled; the scope and limits are recorded below.

## Failure and correction

The shipped 0.3 controller required an ordinary `Host` header when a request included `Origin`. HTTP/2 sends its target in `:authority`; the HTTP stack exposes that authority in the request URI, and an ordinary `Host` field is optional. A browser could therefore load the page and have its same-origin login POST rejected before authentication.

The retained [baseline report](validation/history/m031-origin-baseline.json) uses the exact shipped controller SHA-256 `35a7dffdd63b57c1d3a199a5ce7a14ef84fe9593b219311ac625389814b39d37`. It negotiates real TLS HTTP/2 with ALPN `h2`, verifies the fixture CA and hostname, and sends matching `Origin` and `:authority` without an ordinary `Host`. The login returns **403** with the reported error. The corresponding HTTP/1.1 login returns **200** and issues a session. This is a protocol reproduction with browser-shaped requests, not a rendered-browser test.

Both request paths now call the shared [origin guard](../src/origin.rs):

- Use the request URI authority for HTTP/2 and the ordinary `Host` for HTTP/1.1. When both are supplied, require equivalent authorities.
- Bind `http` or `https` to the actual listener transport. The request's `:scheme`, forwarding headers and runtime enforcement mode cannot substitute a different transport.
- Compare normalized origins, including DNS name case, standard default ports and IPv6 representation. A TCP port forward is supported because the browser's request authority supplies the public port.
- Reject different hosts, ports or schemes; opaque or malformed origins; duplicate origin/host/fetch-site fields; conflicting authorities; and cross-site or same-site cross-origin fetch metadata.
- Keep independent session/token authentication and the appliance's LAN management policy. Requests without browser origin metadata still need the existing credentials for protected operations.

The fix does not add CORS allow headers, trust `Forwarded`/`X-Forwarded-*`, or open WAN management. A different-origin frontend or TLS-terminating proxy is not enabled by this change. Open the console at its own HTTPS address and let it use its relative API paths.

## Evidence and limits

| Check | Result | What it establishes |
| --- | --- | --- |
| Exact shipped 0.3 binary over verified TLS | **38 PASS / 19 FAIL**, 57 checks, complete | Reproduces the HTTP/2 login failure and related authority/metadata defects; original failure remains preserved in the baseline report. |
| Full locked Rust unit/integration suite after the fix | **281 PASS / 0 FAIL / 4 ignored** | [Final Rust log](validation/m031-rust-tests.log). Includes seven actual router integration tests for the server and frontend, plus shared-guard tests. Ignored Unix-socket host tests remain ignored, not passes. |
| Final 0.3.1 release binary over verified HTTP/1.1 and HTTP/2 | **57 PASS / 0 FAIL**, complete | [Actual release-binary report](validation/m031-origin-protocol-results.json): login, protected status/mutation, logout/revocation, conflicting origins, no CORS relaxation and unchanged state after rejected mutations. HTTP/2 negotiates `h2` with no ordinary `Host` in browser-shaped requests. |
| Embedded UI DOM integration against the final release binary | **105 PASS / 0 FAIL**, no JavaScript errors | [Actual release-binary DOM report](validation/m031-dom-results.json). This is jsdom execution, not rendered-browser or HTTP/2-origin evidence. |
| Engineering and Buildroot-base ISO construction audits | **PASS**, both profiles | [Engineering final-harness audit](validation/m031-engineering-final-harness-image-hotfix.json), [Buildroot-base audit](validation/m031-source-image-hotfix.json): two/three changed initramfs records respectively; exactly two changed ISO regular-file payloads in each image. All other archive records and ISO regular-file payloads, including bootloader files, remain byte-identical. |
| Final engineering ISO through the real unprivileged frontend and typed IPC | **26 appliance checks PASS; 57/57 protocol checks PASS; 0 FAIL** | [Appliance observations](validation/m031-engineering-origin-boot-results.json), [HTTP/1.1 and HTTP/2 results](validation/m031-engineering-http-origin-results.json). Complete default-BIOS diskless run on the exact final ISO. |
| Final Buildroot-base ISO through the same live boundary | **26 appliance checks PASS; 57/57 protocol checks PASS; 0 FAIL** | [Appliance observations](validation/m031-source-origin-boot-results.json), [HTTP/1.1 and HTTP/2 results](validation/m031-source-http-origin-results.json). Independent complete default-BIOS diskless run on its exact final ISO. |
| Full 0.3 packet/model/resilience/BIOS-UEFI update campaigns | **Historical; not rerun for 0.3.1** | Their original hashes and outcomes remain in [VALIDATION.md](VALIDATION.md); they are not hotfix image results. |

The frontend routing tests deliberately use a nonexistent control socket: a valid origin must reach a **503** backend-unavailable response, while an invalid origin must fail with **403** before parsing or IPC. That positive routing test establishes the origin decision, not successful Unix-domain communication. Only a booted-appliance test can establish the latter in this environment.

### Exact final artifacts

| Component | Bytes | SHA-256 |
| --- | ---: | --- |
| Controller 0.3.1 | 5,717,128 | `eacc984d1085d172d765ad7f854e14658bf29163dd4f2dfb97d34d1633126091` |
| Engineering ISO | 78,743,552 | `2b2e033221593e107710f3e19223f28d1954bbee6f3aa8a2f4d937877e230e10` |
| Buildroot-base ISO | 84,541,440 | `4be96b8d24c0ef85aa9b860be88288b5371d07c71a0f276153d2ee6c1100592e` |

Both live frontend and actuator processes in both final guests used that same controller hash. The final-image reports record unchanged ISO, controller, driver, protocol harness and fixture hashes before and after their runs. The protocol reports identify version 0.3.1, verified TLS, both negotiated protocols, all 57 checks and restoration of the initial freeze state. Checksums identify these bytes; they are not publisher signatures.

The [final host validation summary](validation/m031-host-validation.json) binds the source suite, release build, protocol report and DOM report to that controller and the recorded Rust toolchain. It also identifies the preserved initial test failure: a test fixture assumed the old installed release sequence, then was corrected to derive its newer sequence from the actual release. The production anti-rollback checks were not relaxed.

The protocol harness uses private temporary lab state or an explicitly selected fresh Observe-mode test appliance. It never disables certificate verification, retains no passwords/session tokens in its report, and checks state after denied mutations. Its result is a finite regression gate; it does not establish production security, performance, browser layout/CSP behavior or model quality.

### What the final appliance runs establish

Both final ISOs reached their default VGA login prompt and started LAN HTTPS without boot-time keyboard input. The driver then authenticated at the local console to bind the retrieved public certificate fingerprint to the guest before sending verified-TLS web credentials. It observed the actual frontend at UID/GID **65531**, with zero permitted, effective and ambient capabilities and `NoNewPrivs: 1`, and the root actuator with its typed local control socket. Authenticated HTTP/1.1 and HTTP/2 operations passed through that live process boundary. HTTP/2 negotiated **`h2`** and accepted same-origin browser-shaped login without an ordinary `Host` header. Cross-origin/authority/scheme/forwarded-header negatives remained denied, rejected mutations preserved state, and WAN HTTPS access remained blocked.

The two runs used the untouched default **BIOS** entry, **two NICs**, **no writable disk** and **no serial device** in isolated QEMU guests. They completed sequentially without changing host networking. Both appliances remained in **Observe** mode with zero active actions and no pending policy; the initial freeze state was restored. The 26 appliance checks include confirmation of protocol-suite completion, so the counts should not be combined into independent statistical samples or a reliability percentage.

These focused 0.3.1 runs did **not** repeat UEFI boot, persistent installation/disk-only boot, signed A/B activation/rollback, encrypted restore, the one-NIC fallback case, packet/IDS/IPS qualification, storage fault campaigns or actual-model evaluation. The earlier results remain historical in [VALIDATION.md](VALIDATION.md). VMware/ESXi and physical hardware were not exercised. The installed-upgrade guidance below remains code-path guidance rather than a newly demonstrated migration.

The [first engineering driver attempt](validation/history/m031-engineering-origin-probe-attempt/origin-boot-results.json) stopped before protocol checks or test mutations because its console observation command lacked a closing shell quote. The [correction record](validation/history/m031-origin-probe-correction.json) preserves the original driver hash, corrected hash and shell-syntax checks. Product and image bytes did not change; the successful final run has its own complete report. The failed attempt is not counted as a passing product check.

To run the source and release-binary gates from the project directory:

```sh
cargo test --locked
node tests/http-origin-regression.cjs \
  --binary bin/aegis \
  --report /tmp/aegis-0.3.1-origin-results.json
```

The harness launches the selected executable itself and checks its hash before and after. A passing report must identify version 0.3.1, `completed: true`, `success: true`, `total: 57`, `failed: 0` and negotiated HTTP/2 `h2`. The local mode requires `live_enforcement: false`. The separate appliance driver binds endpoint-mode results to the actual image/controller and verifies the guest's certificate before sending credentials.

## Image construction and fresh installations

The 0.3.1 images are scoped incremental repacks of the exact recorded 0.3 ISO for each profile. [controller-hotfix.py](../appliance/validation/controller-hotfix.py) replaces `/usr/bin/aegis` and `/etc/aegis/release.json` inside initramfs; the Buildroot-base profile also updates `/etc/aegis/image-kind`. The final audits verify that every other archive record, the original kernel and the public update trust remain unchanged. At the ISO file level, only `/boot/initramfs.gz` and `/boot/SHA256SUMS` changed; all bootloader files remain byte-identical. Construction preserves each profile's original layout convention and replays its boot layout while regenerating the surrounding ISO metadata. The output is not a fresh full Buildroot or distribution rebuild.

The [engineering repeatability check](validation/m031-engineering-iso-repeatability.json) and [Buildroot-base repeatability check](validation/m031-source-iso-repeatability.json) reproduced their respective final ISO hashes from the same audited payloads. The final engineering audit also binds that unchanged ISO hash to the final common repacker. These checks repeat image packaging; they do not claim repeated controller, kernel or userland compilation.

On one unambiguously blank eligible disk, the fixed ISO follows the existing unattended installation path and writes the fixed kernel/initramfs to initial slot `a`. Fresh settings remain `admin` / `aegis`, VGA login prompt, no serial console, automatically enabled HTTPS, NIC0 WAN/NIC1 LAN, one NIC treated as LAN, and DHCP-first LAN with `192.168.0.1/24` fallback. Management stays LAN-only unless changed explicitly.

The convenience launcher defaults to `aegis-0.3.1-validation-x86_64.iso` and a new version-specific disk, `output/aegis-0.3.1-validation-disk.raw`. An explicitly supplied disk is preserved. Disk boot precedes optical boot, so supplying an old installed disk can run the old controller even while the fixed ISO is attached. Check the displayed/running version; attaching media is not evidence that its controller booted.

## Temporary HTTP/1.1 browser recovery

While still running 0.3, Chrome/Chromium can be started in a dedicated profile with HTTP/2 disabled to reach the already working HTTP/1.1 management path.

Linux:

```sh
google-chrome \
  --user-data-dir="$HOME/.local/share/aegis-http1-recovery" \
  --disable-http2 \
  'https://192.168.0.1:8443'
```

Windows Command Prompt:

```bat
"C:\Program Files\Google\Chrome\Application\chrome.exe" ^
  --user-data-dir="%LOCALAPPDATA%\AEGIS-HTTP1-Recovery" ^
  --disable-http2 ^
  "https://192.168.0.1:8443"
```

The Windows example uses the standard system installation path; adjust it if Chrome is installed elsewhere. On Linux, use the installed Chrome/Chromium executable. In either example, use the appliance's actual LAN URL; for the QEMU convenience launcher use `https://127.0.0.1:18443`. Keep this recovery profile separate from normal browsing. Verify the management certificate fingerprint at the authenticated VGA console using `aegis-console-info`, then establish normal browser trust for that certificate or your operator CA. Both commands preserve TLS verification and browser origin protection. Close this recovery instance after use and resume a normal browser after installing the fix.

Chromium's [current network switch declaration](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/components/network_session_configurator/common/network_switch_list.h) defines `disable-http2`. The [pinned implementation](https://chromium.googlesource.com/chromium/src/+/d2670e109397889d47fd94729205e970ce0c8074/components/network_session_configurator/browser/network_session_configurator.cc) turns off HTTP/2 when that switch is present. These primary sources were checked for this guide. The full GUI recovery commands have not been exercised against an installed Chrome in this validation environment; browser policy or platform packaging may affect command invocation.

## Existing installed systems

### What booting the ISO does

The installer reuses a matched `AEGIS_STATE`/`AEGIS_BOOT` installation and preserves its existing slots. An explicit optical boot of the fixed ISO can use the saved state and fixed web frontend for that session; it does not make the fixed controller permanent on the installed disk. A later disk-only boot returns to the controller already in its slot. An optical/live boot lacks `aegis.slot=a` or `aegis.slot=b`, so the update manager refuses to stage an A/B update there. These behaviors are defined by [install.sh](../appliance/validation/install.sh) and [the update manager](../src/updates.rs).

### Preserve the old disk and install onto a new one

For an operator who does not already own a signing chain, the conservative replacement path is:

1. Recover management with the HTTP/1.1 profile above, or explicitly boot the fixed ISO with the existing installation attached. Verify the console certificate identity and sign in with the saved administrator password.
2. Export a passphrase-encrypted `.aegisbak` through **Updates & recovery**. Keep the backup and passphrase available separately. This is a configuration backup; it does not copy the full audit history or establish new update trust.
3. Shut the appliance down. Preserve and detach the original disk. Attach one new, blank eligible disk to the same VM or appliance, keeping its NIC MAC identities. Boot the fixed ISO for unattended installation.
4. Remove the ISO and boot the new disk. Verify version **0.3.1**, sign in with its fresh credentials, and use the supported encrypted-backup import, review, stage and commit flow. Follow the restore confirmation/recovery status and reconnect at the restored management address with the restored credential.
5. Verify saved interface mapping, management reachability, policy, provider and detection settings. Retain the original disk until the restored installation has been checked.

This is guidance derived from the existing installer and encrypted-restore paths. A complete 0.3-to-0.3.1 migration following these steps has **not** been newly exercised. Keep the same image profile and the required detection components: restore validates configured inspection dependencies. See [UPDATES.md](UPDATES.md#encrypted-backup-contents) for backup contents and restoration boundaries.

### Operator-signed A/B upgrade

The shipped 0.3 public engineering trust key is retained in the repacked images. Its private signing key is unavailable in this workspace. Consequently, **no 0.3.1 bundle signed under that old key is supplied**. Generating another key would create a different publisher identity; it would not restore the old signature chain.

An operator who controls an offline signing key can use the existing [publisher-trust mechanism](UPDATES.md#signing-and-publisher-trust). On the appliance, the protected persistent trust store is `/var/lib/aegis/updates/trust.json`, beside the controller directory and outside configuration backups. An authenticated local administrator can deliberately provision the public trust document there with private root ownership/permissions, preserving or reviewing existing trust entries. The update manager selects this store on its next invocation and checks signer trust again for staging, activation and confirmation. The private signing key stays in the offline signing environment.

Package the exact candidate kernel and fixed initramfs for the same profile with `scripts/pack-update.py`, version **0.3.1**, sequence **301** and minimum source sequence **300**, following [UPDATES.md](UPDATES.md#signing-and-publisher-trust). The candidate's protected release identity must agree with the signed manifest. Boot the **confirmed installed slot**, use temporary HTTP/1.1 access if needed, then upload, stage and activate the operator-signed bundle. The normal signature, compatibility, sequence-floor and A/B health checks remain mandatory. If that installation's sequence floor is already 301 or higher, the 301 bundle is correctly ineligible; changing a manifest label alone cannot resolve that condition.

This operator-controlled path is supported by the existing mechanism, but an end-to-end hotfix upgrade under newly provisioned operator trust has **not** been validated in this run. The image build and browser-access fix do not claim such a result. No trust bypass, manual slot overwrite or factory password reset is part of the hotfix.
