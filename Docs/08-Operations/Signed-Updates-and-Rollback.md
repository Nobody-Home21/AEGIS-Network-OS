# Signed updates, activation, A/B slots and rollback

## Two different upgrade paths

1. **ISO `UPGRADE` / `REINSTALL`**: selects an existing compatible installed disk, preserves state and partition table, replaces the inactive OS slot, and changes boot selector. The ISO operation **does not** use the signed-update health-confirmation protocol.
2. **System > Updates & recovery**: separate signed update bundle staging/activation, protected generation tracking and health-aware confirmation/rollback logic.

Do not conflate the two or claim an ISO upgrade gets automatic health-confirmed rollback.

## Web signed-update workflow

1. Download a release from a trusted source and verify its signature/inventory on a separate build/management host.
2. Make a verified encrypted configuration backup and ensure the old boot slot remains intact.
3. Open **System > Updates & recovery**, inspect installed/trial version and available slots.
4. Upload the authorized bundle, verify upload completion and signature/compatibility results.
5. Stage the update; review what will change (root digest, boot selector, migration generation).
6. Arm/activate at a maintenance window; monitor reboot and health evidence.
7. Confirm only after the new boot passes network, management, service and policy verification. If unhealthy, use the supported update rollback flow rather than manually overwriting a slot.

### Observations

```sh
sudo aegis cli --execute '/system/update print'
aegis status --state-dir /var/lib/aegis/controller
```

The CLI `system/update` menu does not implement package upload/activation; use Web/API. Do not use `dd`, manually replace `rootfs.squashfs`, or edit GRUB trial files on an active appliance without an engineered recovery plan.

## Acceptance tests

Test both BIOS and UEFI guests, both A/B slot directions, signature mismatch, hash mismatch, interrupted upload, failed first boot, rollback, and clean subsequent update. A new ISO's version string alone does not prove that the running Rust controller, kernel and embedded Web assets are all the same release.

---

**UX7 implementation references:** `src/updates.rs`, `appliance/validation/INSTALL.md`, `appliance/buildroot/board/x86_64/grub-ab.cfg`, `README-M38-UX6.md`.
