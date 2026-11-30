# SSH administration and authorized key management

SSH administration is a separate managed service and security boundary, not merely a firewall port rule. AEGIS supports configured listeners, authorized public keys, password policy, identity custody and native process supervision with fail-closed checks.

## Recommended GUI workflow

1. From the physical console, choose **Services > Operational services** or **System > Web access** to locate SSH administration settings (depending on the current UI panel).
2. Select explicit management interfaces and permitted client networks. Prefer **public key authentication**, separate from the web administrator password.
3. Import authorized public keys and verify the server host fingerprint out of band.
4. Keep password SSH login disabled unless there is an approved operational need, and apply strict source restrictions.
5. Stage/confirm the related policy/service configuration. Test a second SSH connection before closing the original console.

### Native CLI toggle

```sh
sudo aegis cli --execute '/system/ssh print'
sudo aegis cli --execute '/system/ssh set enabled=yes'
sudo aegis cli --execute '/system/policy confirm id=<PENDING-POLICY-ID>'
```

This switch does not import keys or configure detailed SSH source policy. Those require the managed GUI/API path; do not assume a generic shell `sshd_config` edit will persist across AEGIS reconciliation or updates.

### Example client validation

```sh
ssh -i "$HOME/.ssh/aegis_admin" admin@192.168.50.1
ssh-keygen -lf /secure/expected-aegis-hostkey.pub
```

Exact SSH username, user provisioning, and host-key availability depend on configured policy and appliance state. Do not accept changed host fingerprints automatically.

## Recovery

If changing SSH scope locks out remote administration, use the local console and a controlled rollback. Preserve a separate backup of the approved public keys and expected host fingerprint. Avoid directly deleting the managed SSH state directory to reset access.

---

**UX7 implementation references:** `src/ssh.rs`, `src/advanced.rs`, `docs/UTM-SSH.md`, `src/router_cli.rs`.
