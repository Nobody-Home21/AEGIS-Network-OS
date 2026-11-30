# Install, Live mode, reinstall and upgrade

## The four supported installer outcomes

The ISO defaults to Live unless the install menu is selected. The local selection/confirmation screen accepts a disk number or name, and **Enter highlights the first disk without authorizing a write**. After disk selection, respond with the exact action offered. The displayed `ERASE` clean-install confirmation is destructive.

| Action | When offered | Preservation behavior |
|---|---|---|
| `LIVE` | Decline installation | No disk writes from installer; saved config may be read through a RAM overlay |
| `ERASE` (or `ERASE sda`) | Confirm selected disk clean install | Quick-clean metadata, new GPT, format EFI/BOOT/STATE, install OS; not a secure wipe |
| `REINSTALL sda` | Matching release identity and valid generation-4 A/B state | Copy new OS into inactive slot; do not reformat or repartition |
| `UPGRADE sda` | Older compatible release, valid generation-4 A/B state | Copy new OS into inactive slot; preserve validated configuration and credentials |

For UX7 the OS release is `0.6.6` (sequence 606), state generation 4. Same-image 0.6.6 -> `REINSTALL`; compatible 0.6.5 -> `UPGRADE`; unsupported older schema generations are rejected rather than silently converted. A separate signed-update workflow exists under **System > Updates & recovery**; it is not identical to ISO `UPGRADE`.

## Clean installation procedure

1. Snapshot the VM / back up other disks. Detach unrelated disks if possible to avoid ambiguous labels.
2. Boot the UX7 ISO and select **Install AEGIS** from the boot menu.
3. Choose the correct **whole disk**, verify its size and existing/blank status.
4. Type `ERASE` only after reviewing the displayed disk path. Previous contents will be lost.
5. Watch for stages: media verification, quick clean, GPT, filesystem creation, copy/verify kernel and root, bootloader and persistent-state commit.
6. On successful message, remove optical/ISO boot media and boot the installed disk.
7. Check persistent state and actual interface addresses before enabling remote access.

The default disk layout contains EFI, BIOS boot, AEGIS BOOT and AEGIS STATE partitions. Installed A/B boot slots permit a newer OS payload to be staged without repartitioning. File systems are formatted only on **clean install**.

## Safe reinstallation / upgrade procedure

1. Export an **independent encrypted backup** and test its readability outside the appliance.
2. Confirm current release, A/B receipt, state generation, disk health and no pending network, policy, credential, update or restore changes.
3. Boot the target ISO, select the existing disk and review whether `REINSTALL` or `UPGRADE` is offered.
4. If absent, **do not choose ERASE as an upgrade substitute**. Return to Live and investigate the compatibility error.
5. Enter the exact displayed command, e.g. `UPGRADE sda`. The installer validates preserved files and disk identity again, then writes the inactive boot slot.
6. Remove ISO and boot. Confirm management, routes, DNS, DHCP, firewall, AI provider credentials, logs and UTM service state.
7. Preserve the old boot slot until the new release is accepted. ISO preserve is **not** a health-confirmed automatic rollback.

## What does NOT migrate automatically

Unsupported state generations 1-3, an unexpected partition layout, unknown typed settings, invalid saved JSON, missing A/B receipts or unresolved pending transactions block the operation. UX7 supports defaults for optional fields within the recognized compatible generation, not arbitrary schema conversion. No automatic reconciliation of fundamentally incompatible versions is claimed.

## Diagnostics

```sh
# Appliance controller status after boot:
aegis status --state-dir /var/lib/aegis/controller
# Selected local installation state, if available:
cat /run/aegis/install-status.json
# Read-only partition / label inspection:
blkid
lsblk -f
```

Do not run formatting commands against the installed disk merely to repair a failed detection. Consult the storage compatibility report and recovery workflow first.

---

**UX7 implementation references:** `appliance/validation/INSTALL.md`, `appliance/validation/install.sh`, `appliance/validation/iso-storage.py`, `README-M38-UX6.md`, `README-M38-UX7.md`.
