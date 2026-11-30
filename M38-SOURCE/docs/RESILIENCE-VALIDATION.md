# Appliance resilience qualification

The milestone 0.3 fault harness runs the frozen product ISO in a disposable
QEMU BIOS guest. It installs to a new 1 GiB sparse disk using the ordinary
unattended installer, authenticates with the configured administrator account,
and boots the installed release before injecting faults. It does not mount a
guest filesystem on the host or change a host interface, firewall, or disk.

`appliance/validation/resilience-check.py` identifies the input ISO by SHA-256
before testing and verifies that it is unchanged afterward. The report also
identifies the harness and diagnostic fixtures. The fixtures arrive on a
separate read-only optical medium after console authentication; they do not
replace product executables. QEMU has no serial device. The default installer
and initial management startup receive no keyboard input.

## Storage exhaustion

The authenticated diagnostic fixture verifies that the actual state mount is
the disposable disk's `/dev/vda4` ext4 filesystem. It records the saved
controller and network files and the live `inet aegis` nftables table. A bounded
write fills that state filesystem, including its root-reserved blocks. A
second write in the controller directory must fail with `ENOSPC`, and available
space must be zero. The fixture cannot write more than 1 GiB.

While the filesystem is full, the harness attempts an autonomy setting change
and a manual firewall rule change through the real authenticated HTTPS API.
Both must report a storage-space failure. Read-only management must continue
to return the prior settings. The active generation, pending policy, saved
state bytes, and actual kernel policy must remain unchanged; WAN management
must remain inaccessible.

Removing only the fixture's space and probe files must restore capacity.
The harness then requires a successful, observable API mutation and restores
the prior setting. This checks a real storage failure at the exercised
preparation stage. It does not demonstrate every possible failed write, audit
append, journal operation, or later commit boundary.

## Unconfirmed network change and reset

The harness changes the LAN name, label, and MTU through the actual interface
API. It waits until the physical interface and pending transaction both show
that the change has applied. It deliberately does not confirm the transaction.
Before the confirmation deadline, it issues QMP `system_reset` without a guest
shutdown or an additional guest `sync` after application.

After the new boot, the appliance must restore the prior interface settings,
management policy, and routing; increment the durable network revision; remove
the pending transaction; and reject confirmation using its stale ID. The
physical NIC is checked by its stable MAC identity. LAN HTTPS must recover,
WAN HTTPS must remain inaccessible, and the guest boot ID must differ. The
update status must identify the installed disk release, which prevents an
optical boot fallback from being counted as successful disk recovery.

This is a reproducible abrupt **guest reset** with a QEMU disk backend. It does
not qualify arbitrary physical power loss, storage-controller caches, torn
sectors, media corruption, or every possible interruption timing.

## Reproduce

Use the pinned engineering tool closure and the exact frozen product ISO:

```sh
python3 appliance/validation/resilience-check.py \
  --tool-root /path/to/debian-root \
  --iso /path/to/frozen-product.iso \
  --output /path/to/resilience-result.json
```

The output records each observed gate and its time, explicit failure details,
the installed release identity, fixture hashes, actual filled bytes, API error
responses, network recovery, and the exact scope limits. Temporary disks,
screenshots, and credentials are removed when the run finishes. No successful
qualification result should be inferred merely from the existence of this
harness; use the corresponding completed result for the frozen image.

### Observed milestone 0.3 results

Both frozen images completed all 24 gates without a failure:

| Image | Completed result | ISO SHA-256 |
| --- | --- | --- |
| Engineering | `docs/validation/m03-resilience-engineering.json` | `d3935ac0292613a2ff64b691ef698950af290c3343e46e41a9e3464f55d2229b` |
| Source | `docs/validation/m03-resilience-source.json` | `8d1830709992f22d2a36cc1ce454034e46ba84a1ccf0d3411fb026b8934b2f4c` |

Each run filled 689,254,400 bytes on the guest state filesystem. Both attempted
mutations returned HTTP 422 with `No space left on device (os error 28)`.
Saved state and actual kernel rules remained unchanged. Following space
recovery, both runs successfully persisted a new setting. Their abrupt guest
resets occurred before the confirmation deadline, with the remaining time
recorded separately in each report. Both recovered the prior network configuration and
proved that a new guest boot had occurred. These observations have the exact
scope and limits described above.

## Signed update lifecycle fixtures

`appliance/validation/update-lifecycle-check.py` retains its 31 maintenance
acceptance gates. It reads exactly one protected, root-owned
`/etc/aegis/release.json` record directly from the supplied gzip/newc initramfs.
The two test candidates use the baseline release sequence plus one and plus
two. Their version strings include `-lifecycle.<sequence>` to identify them
as synthetic fixtures, and the bundle's minimum source sequence is explicitly
the baseline sequence.

The report includes the full baseline and candidate identities. Disk boot,
activation, and rollback compare full release identities, not just version
strings or sequence numbers. The negative fixture deliberately signs an
invalid kernel; it is not a published release. Four local archive tests cover
identity derivation, exact replacement and preservation of another archive
entry, unsafe/duplicate/truncated records, and sequence exhaustion:

```sh
python3 appliance/validation/test-update-lifecycle.py -v
```
