# Example: protected backup, compatible upgrade and rollback rehearsal

## Objective

Rehearse an upgrade from a verified generation-4 A/B installation without repartitioning the target or losing authenticated policy, WAN settings, provider secrets or TLS material. Use an isolated VM with snapshotted disks first; do not test with a unique production backup.

## Stage A — baseline

1. Record the installed release, active boot slot, state generation and full interface inventory in the Web GUI **System → Disk & installation**.
2. Create an encrypted backup in **System → Updates & recovery** and verify it can be listed, downloaded and inspected without plaintext credentials in logs.
3. Export the current typed policy and network configuration to protected operator storage, with generation/revision IDs and timestamp.
4. Capture baseline signed update trust roots and hardware disk identity (`diskseq`/physical identifier) without publishing secrets.
5. Verify all pending network and policy transactions are confirmed or rolled back; do not proceed with ambiguous revisions.

## Stage B — installer eligibility

1. Boot the proposed UX7 ISO as removable boot media.
2. Select the expected installation disk, verify its stated size and device identity.
3. Read the detected installed and ISO version. `REINSTALL <disk>` must be offered only for matching release identity; `UPGRADE <disk>` only for an older compatible release. If preservation is not offered, **do not choose ERASE**.
4. Record verified preservation metadata and leave the existing partition layout untouched.
5. Type the exact offered preservation command and let the installer update the inactive OS slot.

## Stage C — validation

1. Remove ISO and boot from installed disk.
2. Verify management access, source state generation, configured interfaces and routes.
3. Compare protected configuration/secret file hashes through an authorized integrity tool rather than exposing secret bytes.
4. Confirm DHCP, DNS, firewall/NAT, SD-WAN monitoring, AI provider reference and certificate identity.
5. Check audit for expected installation and startup records and no unexpected configuration reset.
6. Inspect A/B slot state and pending recovery selector; exercise rollback in the VM before trusting it on hardware.

## Explicit stop conditions

- No verifiable generation-4 compatibility, no stable disk identity or ambiguous state labels.
- Missing saved controller/policy/secret files, changed hashes after consent, or pending unconfirmed configuration.
- Incomplete boot slot, failed cryptographic media verification, missing partition, or unexpected filesystem formatter invocation.
- No tested backup restore capability or management console access.

**No migration from unsupported old state generations is implied.** If the installer refuses a generation, preserve the disk and plan a separate reviewed export/migration procedure; do not force it through clean installation.

---

**UX7 implementation references:** `appliance/validation/install.sh`, `src/storage.rs`, `src/backup.rs`, `README-M38-UX6.md`.
