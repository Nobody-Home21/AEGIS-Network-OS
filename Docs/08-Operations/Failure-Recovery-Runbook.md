# Recovery procedures for failed changes and boot failures

## Safe priorities

Maintain a working local console, do not erase preserved state, and do not disable hash/signature enforcement. Distinguish an **incomplete network transaction**, an **inactive-slot OS write**, a **restored backup awaiting confirmation**, and a **failed runtime service**; each has different recovery commands and ownership.

### Failed network edit

```sh
sudo aegis cli --execute '/system/network print'
sudo aegis cli --execute '/system/network rollback'
sudo aegis cli --execute '/interface print'
```

If the daemon is stopped and rollback state exists, `aegis network-rollback --state-dir ...` is a maintenance command. Do **not** run it while another controller writer is active; use the native CLI first.

### Failed policy edit

Inspect `GET /api/snapshot` for pending policy and the previous revision. Do not guess that network rollback will revert a firewall-only change. When policy confirmation is still possible, make a deliberate change-control decision; otherwise use the documented expired-policy/backup recovery process.

### Failed ISO upgrade/reinstall

1. Verify the installer never executed `sfdisk` or `mkfs` on a preserve path.
2. If new OS failed to boot, inspect the old A/B slot and selector through controlled recovery media. Retain original filesystem and state.
3. Boot Live with saved settings over a read-only source/volatile overlay if compatible; inspect `installation.json`, source release and state generation.
4. Restore a known-good signed image or reinstall **without erase** only if the compatible preservation check passes.

### Failed encrypted restore

Use the managed restore state machine, not filesystem copying over a running actuator. A staged restore can be canceled; an interrupted commit can be recovered using its recorded transaction ID after stopping all writers. Preserve the original backup and current state for investigation.

### Emergency offline checklist

Record disk serial/size/labels, full source ISO hash, partition layout, current and previous OS releases, effective control socket, installed state generation, audit status, management IP and network link carrier. Do not run `fsck -y`, reformat or rewrite GRUB until an independent backup/snapshot is secured.

---

**UX7 implementation references:** `src/network.rs`, `src/runtime.rs`, `src/backup.rs`, `src/updates.rs`, `appliance/validation/iso-storage.py`.
