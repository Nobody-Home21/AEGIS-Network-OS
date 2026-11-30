# Frequently asked questions and operational decisions

### Is AEGIS CLI fully RouterOS-compatible?

No. It borrows menu-style navigation but supports a closed, typed set of menus and verbs. See the generated menu index and `03-Administration/Router-Style-CLI.md`. Unsupported syntax must not be guessed.

### Can I choose between WAN interfaces from the dashboard?

Yes. The interface selector remembers the last choice in that browser, using local storage. This is a local UI preference, not a controller-wide traffic routing policy.

### Why did Save verified provider appear not to work?

An earlier UI used `form.id` where an input named `id` could shadow the form element's native ID property. UX7 uses collision-safe form identification and has Chromium regression tests. If the deployed image still fails, check that the image embeds the corrected UI and inspect the authenticated API response.

### Can I type any arbitrary AI model ID?

The UX7 editor accepts a typed model ID. Discovery is opportunistic and may fail; manual entry is retained. Connection tests must be run against the real provider and do not imply unlimited capabilities or permission to change the network.

### Why does DHCP Release not immediately restart DHCP?

Release places the interface into a temporary manual-release state that survives network reconciliation until an explicit Renew or reboot. Protect management interfaces from accidental release.

### Does the first-time wizard provide strict active/passive failover?

Not in this release: its dual-WAN failover preset uses strongly skewed weights rather than a strict zero-traffic standby. Validate it with new sessions and live routing tests, and do not promise seamless survival of a public IP change.

### Can I upgrade without partitioning or reformatting?

For a verified compatible generation-4 A/B install, `REINSTALL` or `UPGRADE` writes the inactive root slot while preserving state and partition layout. If compatibility checks fail, the safe behavior is refusal. There is no generic migration engine from all earlier state generations.

### Can I securely sanitize a disk with `ERASE`?

No. In UX7 `ERASE` is an installation clean/repartition operation, not a NIST-style storage sanitization. Use a storage-specific secure erase workflow for data-remanence requirements.

### Why does the public API reject a valid-looking request?

Check the exact method/path, `Authorization: Bearer` token, JSON content type, trusted TLS certificate, same-origin requirements when browser-origin metadata is supplied, `expected_revision`/`expected_generation` and any pending transaction. No arbitrary query strings are allowed for state changes.

### Can AI change firewall rules directly?

Not by issuing shell commands. AI runs in a restricted worker and produces bounded proposals subject to controller validation, configured modes, and activation controls. Follow the security/AI guides before enabling autonomous response.

### How can I tell if a capability is ready for deployment?

Source availability and passing unit tests are insufficient for hardware qualification. The `11-Playbooks/Preproduction-Acceptance-Checklist.md` requires real network, power-failure, updates, install, failover, and recovery evidence for the exact image.

---

**UX7 implementation references:** `src/router_cli.rs`, `web/app.js`, `web/quickstart.js`, `src/control.rs`, `README-M38-UX7.md`.
