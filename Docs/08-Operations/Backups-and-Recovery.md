# Encrypted backups, local vault and safe restore

## What a backup may contain

AEGIS's encrypted backup can contain policy, network, authentication state, provider credentials, certificates/TLS keys, SSH host identity, selected Geo CSV, VPN secret references and related runtime settings. Treat it as **highly sensitive** even when encrypted. Keep a tested passphrase separate from the backup file; do not email it or store it on the same appliance exclusively.

### Web export

1. **System > Updates & recovery** > **Export encrypted configuration**.
2. Choose a strong passphrase (current UI requires at least 12 characters; check the appliance's enforced byte bounds).
3. Download `.aegisbak` and verify complete transfer and expected file size.
4. Store the backup offline with change ID, OS release, date and SHA-256; test an isolated restore procedure before relying on it.

### Local backup vault

The page also offers a protected local encrypted backup vault. It is useful for fast rollback but should **not** replace independent off-appliance copies, especially during hardware failure or destructive `ERASE` installs.

### Restore workflow

1. Take a separate pre-restore backup, verify appliance hardware/OS compatibility.
2. Upload an encrypted backup and passphrase; the controller authenticates it and validates its contents **before** staging.
3. Review the restore summary, identity, configuration generation, management/NAT impact and pending transactions.
4. Stage, commit in the approved maintenance boundary, and verify health before final confirmation.
5. If the restored management address disconnects, use physical console/local rollback; do not repeatedly overwrite state while writers run.

### CLI inspection/maintenance

```sh
sudo aegis cli --execute '/system/backup print'
aegis inspect-saved-config --state-dir /var/lib/aegis/controller
# The following are supervisor/maintenance commands, not ordinary live edits:
# aegis restore-recover --state-dir /var/lib/aegis/controller
# aegis restore-commit --state-dir ... --id <ID>
# aegis restore-rollback --state-dir ... --id <ID>
```

`restore-*` commands must be used only with all writers stopped and correct staged-ID ownership. Prefer the GUI's guided flow. The native CLI `system/backup print` is read-only; there is no `/system/backup save` verb.

### After restore

Verify administrator login, managed interface IDs, actual VLAN/bond names, DHCP/DNS, signed-update status, service credentials, TLS trust, UTM signature freshness and audit continuity. A cryptographically valid backup may still contain network settings incompatible with a different hardware inventory.

---

**UX7 implementation references:** `src/backup.rs`, `src/backup_vault.rs`, `src/updates.rs`, `web/app.js`.
