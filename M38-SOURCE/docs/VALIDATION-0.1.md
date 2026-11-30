# AEGIS Network OS 0.1 — automatic deployment validation

**Historical baseline:** these results belong to the 0.1 image and are not counted as new 0.2 tests.

**Date:** 24 November 2026. **Release class:** executable engineering appliance.

The current controller and BIOS image were rebuilt after the sanity review. This record describes observed behavior, links each VM result to the exact ISO hash, and separates implemented functions from production qualification. The defect register is [audit-findings.json](validation/v0.1/audit-findings.json).

## Result summary

| Gate | Passed | Failed | Evidence / scope |
| --- | ---: | ---: | --- |
| Rust unit and integration tests | 127 |0| [Policy, API/auth, network transactions, providers, evidence and recovery](validation/v0.1/rust-tests.log) |
| UI DOM integration with the exact release binary | 60 |0| [Served embedded UI, real lab API and isolated worker](validation/v0.1/dom-results.json) |
| Exact target BusyBox DHCP parser | 23 |0| [Valid hosts, masks, subnet boundaries and invalid options](validation/v0.1/dhcp-parser.json) |
| Seven real network scenarios | 125 |0| [DHCP/fallback, delayed WAN recovery, one/two/three NICs, changes and fault recovery](validation/v0.1/network-results.json) |
| Unattended installer and full cold boot | 28 |0| [Blank target, data preservation, persistent credentials/settings and ambiguity](validation/v0.1/installer-results.json) |
| External VGA and HTTPS | 31 |0| [Actual boot, login, shared password and web availability](validation/v0.1/vga-boot-results.json) |
| Authenticated console, networking and restart | 70 |0| [Service startup, privacy, retained state and writer exclusion](validation/v0.1/iso-vga-boot.log) |
| Real kernel, packet, Suricata and worker | 52 |0| [nftables, NAT, DNS/DHCP, NFQUEUE, real IDS/IPS and privilege drop](validation/v0.1/iso-vga-boot.log) |

The source archive contains the Rust controller, embedded web console, configuration, regression tests, image/installer recipes, operating documents, dependency locks and the Linux x86_64 release executable. The ISO includes Linux, nftables, dnsmasq, Suricata, the unattended BIOS installer and required utilities. Model weights and inference servers are external. Initial autonomy remains Observe until configured.

## Behavior tested for this update

Fresh boot presents a VGA login prompt and enables HTTPS automatically. No serial device or installer keypress is used. The requested console and web credentials are `admin` / `aegis`, with no forced password-change gate. The web interface supports voluntary password rotation, and console `passwd` updates the same credential. Tests verify incorrect-password rejection, session revocation, web/console synchronization and a changed password surviving a full disk-only cold boot.

Automatic NIC discovery assigns the first physical NIC WAN and the second LAN, or the sole NIC LAN. Additional NICs remain configurable. LAN tries DHCP first and uses the supplied address; it falls back to 192.168.0.1/24 without a valid lease. A leased LAN does not start a competing DHCP pool. Actual HTTPS connections verify the effective management-IP certificate name. WAN management is inaccessible by default and requires explicit allowance plus interface selection.

The interface gate edits a real NIC name and MTU through the web API, reconnects and confirms the new configuration, enables and disables WAN management, and leaves a later candidate unconfirmed to observe the actual 120-second rollback. It kills the monitor to verify init respawn, interrupts an active network setup to exercise stale-lock recovery, and simulates a partial rename by leaving a physical NIC at its reserved temporary name before restarting. A seventh scenario keeps WAN carrier up with no initial DHCP server, starts that server only after LAN management is available, and requires automatic lease acquisition and routed-state recovery. Pure DHCP clients keep retrying, while DHCP-fallback clients stop before the local DHCP server starts. Unchanged renewals avoid needless service restarts; address changes share a lock with policy activation. These are isolated fault scenarios, not a general power-loss campaign.

The installer tests use disposable QEMU disk files. They install one blank disk without keypresses, preserve a second disk with data far from partition-table sectors, boot without the ISO, and verify saved credentials, controller configuration and NIC settings. Two blank targets remain untouched. Duplicate existing state volumes keep remote management closed and remain unchanged, preventing an unreadable/ambiguous saved password from becoming a factory web login.

The default and role semantics are documented in [APPLIANCE.md](APPLIANCE.md). Disk eligibility and layout are in [INSTALL.md](../appliance/validation/INSTALL.md).

## Software and UI evidence

The complete Rust output is [rust-tests.log](validation/v0.1/rust-tests.log). Its 127 passed tests include 13 internal storage/telemetry/worker/auth tests, 15 provider-protocol tests, 3 actual-server inference-race tests, 2 TLS tests, 10 API security tests, 18 network configuration/recovery tests, 31 policy/compiler tests and 35 runtime security/defense/history tests.

Network regression cases cover one/multiple NIC defaults, effective DHCP address scope, no competing DHCP server, explicit WAN access, protected management ordering, manual rule evaluation order after rename, overlapping learned subnets, forged lease observations, invalid or lockout-producing configuration, monotonic revisions, rebooted candidates, no-NIC local recovery, legacy saved NIC migration, large rollback snapshots, static DMZ services, unusable addresses and real audit-storage failure.

Authentication tests cover default login, incorrect credentials, logout, persistent password changes, old-session invalidation, same-origin checks, strict/bounded request bodies, rate limiting, audit confidentiality and an actual audit-path failure. A durable password/network operation reports a trailing audit failure truthfully with a warning rather than pretending the operation did not happen.

The final DOM suite runs against the exact release binary and executes its served embedded HTML/JavaScript. The report records that binary's SHA-256 and asserts its embedded assets match the source being packaged. It exercises all workspaces, manual policy ordering, provider and model-worker fixture flows, correction/freeze, shared administrator login, interface editing, confirmation/rollback, logout clearing and stale-response rejection. One labeled fixture checks audit-warning presentation; backend storage-failure semantics are covered separately.

**DOM limitation:** jsdom 31 is not a rendered browser. Actual pixels, mobile geometry, focus/accessibility behavior and browser enforcement of CSP remain unverified. Header contents are checked structurally. Model endpoints are labeled local protocol fixtures, not real vendor accounts or model-quality tests. Details are in [dom-results.json](validation/v0.1/dom-results.json).

## Real packet, sensor and worker evidence

The console gate boots the ISO through SeaBIOS and ISOLINUX, inspects the actual VGA framebuffer, and authenticates through the virtual keyboard. It checks the shared password and privacy permissions, no serial getty, effective automatic routing/DNS, protected API access, controller supervision and exclusive writer lock. It submits 288 evidence records to create a state snapshot larger than 1 MiB, verifies API health and an unlimited controller file-size limit, and restarts services without losing retained state. Stdout is bounded through a separate FIFO drain.

A separate network namespace inside that same guest runs 52 kernel checks: six actual generated nftables policies compile/apply/reapply; LAN-to-WAN routing and IPv4 NAT pass; unsolicited WAN-to-LAN traffic is blocked; temporary containment enforces and expires; DNS resolves and DHCP supplies a lease. NFQUEUE fails closed without a listener and honors separately configured bypass. A real Suricata listener passes ordinary HTTP, alerts and passes a harmless IDS marker, and drops a distinct harmless IPS marker. Real EVE is imported by the controller.

The root-appliance worker check observes UID/GID 65532, zero effective/permitted/ambient capabilities and `NoNewPrivs=1`, and reaches an in-guest Ollama-protocol fixture that abstains. It proves the exercised worker path, not full filesystem/syscall/network confinement.

QEMU uses restricted user-mode networking, software emulation, two virtual CPUs and 768 MiB per appliance VM. Fallback cases use a separate static LAN peer with no upstream DHCP service. No test creates a host TAP/bridge, modifies the host firewall, formats a host disk or enables a production endpoint. Restricted user-network DHCP can omit a default gateway; actual routed/NAT packet behavior is verified separately inside the guest namespace. These are not Internet-connectivity tests.

The complete sanitized console/packet log is [iso-vga-boot.log](validation/v0.1/iso-vga-boot.log). Screenshots, live session tokens and changed passwords are private test intermediates and are not delivered.

## Integration defect found by the guest tests

The first integrated DHCP boots correctly received lease offers but the target BusyBox `awk` rejected exponentiation in the subnet validator. This was not visible in the host parser checks. The hook now computes the subnet size with integer doubling. A new reproducible gate uses the exact pinned target BusyBox shell/awk/grep, and all 23 cases pass. The replacement ISO's full DHCP and installation gates were rerun. See [dhcp-parser.json](validation/v0.1/dhcp-parser.json) and [dhcp-parser-check.py](../appliance/validation/dhcp-parser-check.py).

Other corrected findings include manual INPUT bypass of LAN-only management intent, a 256 KiB read/8 MiB write mismatch for network rollback snapshots, manual-rule reorder during automatic reconciliation, legacy configuration replacement, stale network locks and monitor failure, physical/virtual MAC ambiguity, temporary rename recovery, post-commit audit errors, and stale protected UI responses after logout. The defect register records scope and evidence; passing these checks does not establish that every possible defect has been found.

## Footprint and identities

| Artifact | Bytes | MiB | SHA-256 |
| --- | ---: | ---: | --- |
| BIOS installation ISO | 46,862,336 | 44.69 | `ca1b26313442d82a873d626558b03a8778b993dff8394deebfc8dbff75e5b4d2` |
| Compressed initramfs | 34,151,698 | 32.57 | `dbcff8fda57f769549dba3885345086c578be61614e0e67f4edc5b4cd4dc8fdb` |
| Kernel | 12,171,200 | 11.61 | `14159c607ad9762133db41e479dafecde1d6a5fe715a8d65d292a3262e4b6bed` |
| AEGIS controller and embedded UI | 4,593,776 | 4.38 | `dedca33625e57696b4cd1e245ecf078f189cfbcb95f9df6f7c87242d9ffdc6b0` |

The controller embeds its web assets. It was built with Rust 1.100.0 for `x86_64-unknown-linux-gnu`, release optimization, LTO and stripped symbols. It dynamically depends on glibc/libm, libgcc_s and the ELF loader; the image supplies its pinned library closure. The declared minimum Rust version is 1.88; that minimum was not separately qualified.

| Observation in the 768 MiB guest | Measured value |
| --- | ---: |
| Kernel MemTotal | 730,244 KiB |
| Fresh routed startup MemAvailable | 538,412 KiB |
| Fresh controller RSS, sensor disabled | 6,824 KiB (6.66 MiB) |
| Controller RSS after retained-state restart | 13,756 KiB (13.43 MiB) |
| Retained-state guest MemAvailable | 537,500 KiB |
| Active Suricata test sensor RSS, two marker rules | 41,588 KiB (40.61 MiB) |
| Sensor-active guest MemAvailable | 503,308 KiB |

The 288-record retained-evidence snapshot was 1,224,565 bytes and survived a controlled service restart.

These measurements include the documented configuration, not an LLM runtime or production signature set. They do not establish minimum RAM, line-rate forwarding, throughput or worst-case latency. The installer accepts an eligible disk of at least 512 MiB, with a 128 MiB BIOS boot partition and the remaining space used for state. Full-device blank verification takes longer on large disks.

Exact identities are recorded in [controller-build.json](validation/v0.1/controller-build.json), [appliance-results.json](validation/v0.1/appliance-results.json) and [image-file-manifest.json](validation/v0.1/image-file-manifest.json). [rust-components.json](validation/v0.1/rust-components.json) inventories resolved Cargo components including development dependencies; it is not a full OS SBOM. The pinned Debian package/source/license acquisition record is [VALIDATION-IMAGE-SOURCES.md](VALIDATION-IMAGE-SOURCES.md).

## Buildroot and remaining qualification

The delivered working installer is the Debian-derived BIOS profile. The separate Buildroot 2026.08.2/Linux 6.12.117 source profile previously resolved and passed host dependency checks; its complete toolchain/kernel/root/disk build was not finished. No completed Buildroot/UEFI disk image is claimed. The BIOS cold-boot persistence result does not establish UEFI, Secure Boot or signed update behavior.

Remaining release gates include independent security/dependency review and fuzzing, adversarial detection evaluation, real vendor/model qualification, a rendered-browser/accessibility audit, VMware and physical hardware, sustained traffic and overload, long-duration soak, full-disk and power-loss campaigns, trusted-clock recovery, stronger management/actuator separation, signed A/B updates, MFA/RBAC, HA and independent audit retention. The current build has no autonomous software patch deployment, model-weight self-training or guarantee that a false positive cannot recur.
