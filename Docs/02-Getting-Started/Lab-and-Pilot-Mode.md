# Lab mode and controlled pilot workflow

## Meaning of lab mode

`aegis serve` without `--apply` runs a safe lab with configuration, policy validation, logging and model interactions, but does not apply host firewall/network changes as a live appliance. The Web UI distinguishes **LAB / NO ENFORCEMENT** from live appliance status. Do not interpret lab "applied" messages as proof of Linux kernel enforcement.

```sh
# Development host, after building the Rust project and installing dependencies:
aegis init --state-dir .state
aegis serve --state-dir .state --listen 127.0.0.1:8088
# In another terminal:
aegis status --state-dir .state
```

The repo also includes `scripts/run-lab.sh`; inspect its documented flags and prerequisites before running it. `--apply` causes actual host policy changes and should only be used in a disposable network namespace or dedicated test VM; it is not required to evaluate GUI workflows.

## Recommended test matrix

1. Authentication: default-credential rotation, session expiry and logout.
2. Network: static/DHCP address, route, interface carrier and pending rollback.
3. Firewall: compile-only, baseline forwarding, NAT, reject an invalid rule.
4. Services: DHCPv4/v6, DNS and separate router-local DNS modes.
5. Security: clean and malicious synthetic EVE evidence, signature availability, UTM service status, fail-closed behavior.
6. AI: isolated model discovery/test, manually entered model IDs, safe credential storage and readback.
7. OS: clean BIOS/UEFI install, re-install, upgrade, boot from installed disk, backup/restore.
8. Dual WAN: primary path, loss/recovery of an uplink, new-session routing and established-session limitations.

Use `09-Engineering/Validation-and-Test-Matrix.md` for repeatable commands and acceptance criteria.

---

**UX7 implementation references:** `src/main.rs`, `README.md`, `scripts/run-lab.sh`.
