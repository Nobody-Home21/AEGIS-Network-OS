# Source, Rust, Buildroot and live-appliance validation matrix

## Layered validation

| Gate | Tool or path | What it establishes |
|---|---|---|
| Source preflight | `python3 -B scripts/release-sanity.py` | Fast syntax/parity and selected source contracts |
| CLI parser | Rust `src/router_cli.rs` tests | Valid paths/verbs, limits and rejection of shell fragments |
| UI provider regression | Python Playwright Chromium tests | Actual form submits, stale probe and error handling with synthetic API |
| Installer storage | `tests/m38/test_iso_storage.py` | File-based storage policy/quick-clean and preservation contracts |
| Installer consent | `tests/m38/test_m26_installer.py` | Explicit local target selection and write guard |
| Rust controller | `cargo test` with exact lockfile/toolchain | Runtime-unit and integration tests, not an ISO |
| UTM lock contention | repeated `--test utm` filtered test | Checks lock conflict safely preserves ACL |
| Buildroot image | UX7 builder `--all` | Compiles cross-target, creates and verifies ISO |
| Guest BIOS/UEFI | QEMU/VMware disposable VM | Firmware boot, installer, persistent state, first boot |
| Live network | isolated routers/switches/VM interfaces | DHCP/DNS, NAT, routes, SD-WAN probes, IPS, failover |
| Security operations | planned acceptance cases | Auth, secrets, rollback, backup, update, audit integrity |

## Useful commands

```sh
python3 -B scripts/release-sanity.py
python3 -B -m unittest discover -s tests/m38 -p 'test_iso_storage.py' -v
python3 -B -m unittest discover -s tests/m38 -p 'test_provider_form_browser.py' -v
node --check web/app.js
node --check web/quickstart.js
# On a host with a suitable Rust toolchain and dependencies:
cargo test --locked
```

Use the release builder's actual Rust toolchain path rather than running `cargo test` under an incompatible version. A test that cannot run because Chromium, `jsdom`, kernel namespaces or hardware are missing is **not a pass**.

## Targeted failure reproduction and acceptance

1. UTM EAGAIN lock test: execute repeatedly, ensure at least one test actually ran on each invocation; an empty test selection is not success.
2. Browser Save verified provider: reproduce on old UX6 assets, then pass on UX7 in real Chromium; verify on a real API before production.
3. Installer: boot ISO with a used disk and confirm `ERASE` triggers bounded metadata wipe, correct GPT, filesystem labels, A/B copy and reboot.
4. Preserve: install older compatible generation-4 release, configure secrets/DNS/DHCP, then `UPGRADE`; verify partition table and UUIDs unchanged, configuration byte hashes unchanged during install and settings active on first boot.
5. Network: interrupt confirmation and prove rollback restores management and WAN routes; do not test only successful staging.
6. AI: failed discovery retains editable Model ID, stale probe revokes verified status, partial vault write surfaces a truthful error.
7. SD-WAN: down/up each WAN and check both fresh flows and expected failure of established public-source NAT sessions.
8. UTM: signatures, healthy scanner, fail-closed cases, explicitly spliced TLS and no cache bypass while mandatory scanning is enabled.

## Release result interpretation

Do not merge a 71/71 source preflight with 9/9 synthetic browser tests and claim 80/80 production acceptance. Each gate has a different target and artifact identity. Link every PASS to the source or ISO hash, runtime platform and completed tests; mark pending/unrun/timed-out explicitly.

---

**UX7 implementation references:** `scripts/release-sanity.py`, `tests/m38`, `src/utm.rs`, `README-M38-UX7.md`.
