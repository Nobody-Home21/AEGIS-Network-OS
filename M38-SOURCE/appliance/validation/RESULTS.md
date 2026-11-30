# AEGIS 0.2 engineering-appliance verification

The current release record is [VALIDATION.md](../../docs/VALIDATION.md). It identifies
exact controller and ISO hashes, completed checks, observed failures, measured
footprint and remaining qualification. Each VM report names the image it actually
booted. Historical 0.1 results are preserved separately in
[VALIDATION-0.1.md](../../docs/VALIDATION-0.1.md); they are not new 0.2 results.

## Reproducible gates

| Harness | Exercised behavior |
| --- | --- |
| `boot-check.py --mode selftest --control-probe <compiled-probe>` | Default VGA login, HTTPS, shared credentials, all web-thread privileges, actual local IPC authorization, kernel hardening, native rule validation and sensor lifecycle, packet/IDS/IPS and worker checks. |
| `installer-boot-check.py --firmware bios` / `--firmware uefi` | Unattended installation, data preservation, installed disk-only boot, saved credentials/configuration and ambiguous-target handling. |
| `bootloader-ab-check.py --firmware bios` / `--firmware uefi` | One-attempt trial consumption, unconfirmed/bad-kernel fallback, slot confirmation and corrupt trial-state recovery. |
| `update-lifecycle-check.py` | Actual authenticated backup/restore, signed bundle staging, appliance-initiated reboot, independent health confirmation and invalid candidate recovery. |
| `automatic-network-check.py` | One/two/three NIC DHCP and fallback scenarios, overlap protection and optional interface/rollback/monitor-failure mutations. |
| `delayed-dhcp-check.py` | Delayed WAN lease acquisition without an injected link toggle, restored routing and retained LAN-only management. |
| `dhcp-parser-check.py` | The exact pinned target BusyBox DHCP lease parser. |

Compile the guest-only boundary observer from `control-probe.rs` with the qualified
Rust compiler. `detection-selftest.sh` is uploaded by the authenticated guest gate;
it is not part of normal appliance startup. Test-only diagnostic endpoints are
scoped to isolated disposable networks. The harnesses use disk-image files and
QEMU user networking; they do not format a host disk or change a host firewall,
bridge, TAP or route.

The source-image acquisition, package/source/license record and tool setup are
in [VALIDATION-IMAGE-SOURCES.md](../../docs/VALIDATION-IMAGE-SOURCES.md). The shared
unattended disk-selection contract is in [INSTALL.md](INSTALL.md). Source-built
images and engineering images have separate hashes and qualification records.

QEMU BIOS/OVMF evidence does not qualify ESXi, physical hardware, Secure Boot,
production detection quality, sustained throughput or worst-case latency.
