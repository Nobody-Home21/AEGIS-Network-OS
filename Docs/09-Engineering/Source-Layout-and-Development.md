# Source tree, architectural modules and development setup

## Important source paths

| Area | Main paths |
|---|---|
| CLI executable and subcommands | `src/main.rs`, `src/router_cli.rs` |
| Frontend HTTPS API and trust boundaries | `src/frontend.rs`, `src/control.rs`, `src/server.rs`, `src/origin.rs` |
| Browser UI | `web/index.html`, `web/app.js`, `web/app.css`, `web/quickstart.js`, `web/sdwan-ui.js`, `web/security-ui.js`, `web/behavior-ui.js`, `web/service-flow.js` |
| Network/DHCP/physical identity | `src/network.rs`, `src/network_routing.rs`, `src/bridge_vlan.rs`, `src/bonding.rs`, `src/offload.rs` |
| Policy and firewall/NAT | `src/policy.rs`, `src/granular_firewall.rs`, `src/runtime.rs` |
| SD-WAN | `src/sdwan.rs`, `src/sdwan_routes.rs`, `src/sdwan_dualstack.rs` |
| Services | `src/services.rs`, `src/services/native.rs`, `src/advanced.rs`, `src/ssh.rs` |
| Security and AI | `src/utm.rs`, `src/detection.rs`, `src/ai.rs`, `src/provider_credentials.rs`, `src/worker.rs` |
| Backup and updates | `src/backup.rs`, `src/backup_vault.rs`, `src/updates.rs`, `src/storage.rs` |
| Appliance image and boot | `appliance/buildroot/`, `appliance/validation/install.sh`, `appliance/validation/iso-storage.py`, `appliance/validation/INSTALL.md` |
| Regression suites | `tests/m32/`, `tests/m33/` through `tests/m38/`, `scripts/release-sanity.py` |
| Source milestone notes | `README-M38-UX7.md`, `README-M38-UX6.md`, `README-M38-SANITY.md` |

## Developer setup (on a Linux engineering host)

```sh
# Inspect pinned package and toolchain information:
cat Cargo.toml
node --version
# Offline policy schema check and compiler after building executable:
aegis check --config config/example-policy.json
aegis compile --config config/example-policy.json --output /tmp/aegis.nft
# Lightweight UX7 source sanity:
python3 -B scripts/release-sanity.py
```

The source has Buildroot-specific cross-compilation and native dependencies. A plain cargo build on an arbitrary laptop may fail without correct native toolchain/compiler and pkg-config setup; use the released builder for ISO qualification.

## Change-control approach

1. Record the exact source ZIP SHA-256 and builder revision.
2. Apply changes in a separate working tree, not by modifying the verified release source in place.
3. Add focused regression coverage for every changed trust boundary and at least one failure/negative case.
4. Rerun Python, JS/Chromium, Rust, Buildroot and real guest tests as applicable.
5. Recompute the full source inventory and ship a **matching** builder. A documentation-only add-on placed into the exact-manifest directory will invalidate the old manifest unless a new release intentionally includes it.

---

**UX7 implementation references:** `README-M38-UX7.md`, `src/main.rs`, `src/server.rs`, `scripts/release-sanity.py`.
