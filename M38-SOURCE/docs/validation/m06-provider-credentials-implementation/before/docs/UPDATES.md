# Signed updates and encrypted configuration recovery

**0.6 compatibility boundary:** AEGIS 0.6 uses state compatibility generation 4, release sequence 600. Generation-1/2/3 updaters reject an in-place transition to this generation. Preserve the existing disk, install onto a separate eligible blank disk and import a fully validated encrypted backup. Generation-1, generation-2 and generation-3 backups remain eligible for typed validation; new exports use generation 4. Backups include the selected country database, inspection authority, referenced VPN secrets and adaptive pattern memory. Native ownership journals remain runtime metadata outside the exchanged controller directory; backup import never claims another appliance's kernel resources. Same-generation signed updates retain the A/B lifecycle. No cross-generation signed update bundle is supplied. [IMPLEMENTATION-0.6.md](IMPLEMENTATION-0.6.md) describes the new implementation and its qualification limits. [VALIDATION-0.5.md](VALIDATION-0.5.md) and its three resumed gates apply only to the recorded frozen 0.5 artifacts.


AEGIS 0.2 adds two independent maintenance paths: an authenticated A/B image
update and an encrypted configuration backup. Both are administrator operations
handled by the local privileged service. AI proposal permissions do not include
software updates, trust-key changes, credential recovery, or backup restoration.

## Image-update boundary

A signed `.aegisupd` bundle contains a strict manifest, one Ed25519 signature,
and the kernel, bootstrap initramfs and root filesystem payloads.
There are no archive paths, command templates, migration scripts, executable
hooks, or model-supplied operations in this format. Payload names are fixed:
`vmlinuz`, `initramfs.gz`, and `rootfs.squashfs`. Generation 4 requires all three.
The bootstrap contains the expected root filesystem SHA-256 digest. The packer
and appliance verifier parse that bounded bootstrap and bind its embedded digest
to the exact signed SquashFS payload before accepting an update. Startup verifies
the selected root image and mounts it read-only; writable service directories
and persistent configuration use separate mounts. Earlier generation-1/2/3
profiles booted an initramfs root and treated SquashFS as optional auxiliary data.
See [IMMUTABLE-ROOT.md](IMMUTABLE-ROOT.md) for the actual trust boundary, including
the absence of Secure Boot and continuous dm-verity verification.

The verifier checks the signer, release identity, architecture, compatibility,
state schema, monotonic release sequence, exact byte lengths, and every SHA-256
digest before changing an inactive slot. It checks payload integrity again while
copying, and checks the staged slot and current signer trust again before boot
selection. Unknown fields, duplicate payloads, extra/truncated bytes, symlinks,
hard links, unsafe ownership, and group/world-writable input files are rejected.

The compatibility identifier is `aegis-x86_64-grub-v1`. Release 0.6 supports
in-place image updates within state compatibility generation 4. Earlier 0.5
images support generation 3, 0.4 images generation 2 and 0.3 images generation 1. Updates requiring a different generation are
rejected. This restriction keeps an image rollback within the retained state's
compatibility boundary; it is not a general-purpose migration framework.
The running candidate's protected `/etc/aegis/release.json` must match the signed
release identity before confirmation.

### Upload and staging

The web interface transfers files in chunks of at most 256 KiB into a private
inbox. A request selects an opaque upload identifier and byte offset, never a
filesystem path. A repeated identical chunk is idempotent; an inconsistent offset
or different repeated bytes are rejected. There can be two active uploads;
expired uploads are removed when a new transfer starts. Individual uploads are
bounded to 1 GiB, and space checks retain a 32 MiB recovery reserve on the state
filesystem. Actual usable update size also depends on the boot filesystem.

Staging writes a new directory for the inactive slot, synchronizes its contents,
and replaces only that inactive slot. The active system and the confirmed boot
selector are untouched. An incomplete copy does not become a boot candidate.
The stage operation advances the persisted release-sequence floor; cancelling
or rejecting that release does not permit replay of older bundles. A retry after
a completed staging transaction needs a newly published, greater sequence.
A later factory image reusing an older state disk raises that floor to its own
trusted release sequence.
After an interrupted copy, a later staging attempt reclaims only unreferenced
directories with the manager's exact generated temporary names. This bounded
cleanup requires no pending transaction and a running confirmed image. It
preflights ownership, permissions and regular files without following symlinks;
the active slots and unrelated paths are preserved.

### Boot selection and fallback

The installed GRUB layout uses `/run/aegis/boot/slots/a` and `slots/b` when the
boot filesystem is mounted. The stable selector and the one-attempt trial
selector are separate environment files:

| File | Purpose |
| --- | --- |
| `grub/good.env` | Last confirmed slot, `aegis_good=a` or `b`. |
| `grub/trial.env` | Pending slot and one remaining trial attempt. |
| Persistent update state | Signed transaction identity, sequence floor, phase, and outcome. |

GRUB consumes the trial attempt before starting the candidate. A subsequent boot
falls back to the stable slot unless the candidate has been confirmed. The fixed
root helper `aegis-boot-slot` accepts only `arm a|b`, `confirm a|b`, and `clear`.
It does not interpret a supplied script or accept arbitrary paths.

The daemon distinguishes boots using the kernel boot ID and corroborates the
running slot through `aegis.slot=`. A candidate is eligible for automatic
confirmation after 15 seconds of uptime and successful independent management,
firewall, networking, state, and service checks. It has a 180-second health
window. A health deadline or candidate-integrity failure clears the trial
selection and requests a reboot into the previous image. A daemon restart is
not a successful candidate boot, and HTTP clients cannot supply health booleans.
Confirmation records durable intent before committing the last-good selector.
If the selector commits but the trailing transaction write is interrupted,
recovery recognizes the committed slot and completes the transaction journal.
It does not attempt to undo a completed confirmation because of that stale write.

A/B selection is distinct from hardware watchdog coverage: an entirely hung OS
still needs a watchdog or a reset before the bootloader can select the fallback.
Update-signature verification is also distinct from UEFI Secure Boot. A physical
or hypervisor administrator who can replace the boot image remains trusted in
this engineering release. Consult the final validation report for the fault
points actually exercised.

## Signing and publisher trust

`/etc/aegis/update-trust.json` provides image-pinned publisher public keys. A
privately controlled persistent `updates/trust.json` beside the controller state
can supply an operator trust store on the next update-manager invocation. It is outside the
configuration backup/restore directory, so restoring a backup does not grant an
additional update signer. Keys can be revoked and can set a minimum release
sequence. No private signing key belongs on the appliance.

The source includes an offline packaging tool requiring Python 3 and the
`cryptography` package. Create and retain the key in your protected build/signing
environment:

```sh
python3 scripts/pack-update.py keygen \
  --key /secure/aegis-publisher.key \
  --trust-output /secure/aegis-update-trust.json \
  --key-id my-aegis-publisher
```

The tool refuses to overwrite a key or trust store. The private seed is stored
with mode 0600. Install only the public trust document into the image or the
protected persistent trust location. A key change through the local console is
an administrator trust decision. Current signer trust is read again for staging,
activation and confirmation.

Build the candidate with its correct protected release identity, then package
those exact bytes. This example is for a future generation-4 patch built as
0.6.1 / sequence 601, updating an existing generation-4 installation at sequence
600 whose retained anti-replay floor is still below 601. It requires a separately
built candidate with that release identity:

```sh
python3 scripts/pack-update.py pack \
  --key /secure/aegis-publisher.key \
  --kernel build/vmlinuz \
  --initramfs build/initramfs.gz \
  --rootfs build/rootfs.squashfs \
  --version 0.6.1 \
  --sequence 601 \
  --state-schema 4 \
  --minimum-source-sequence 600 \
  --output aegis-0.6.1.aegisupd
```

The packer defaults to generation 4 and minimum source sequence 600. Historical
generation-1, generation-2 and generation-3 bundles require explicit options: target sequences
below 400 use generation 1, sequences 400–499 use generation 2, and sequences
500–599 use generation 3; sequences 600 or later use generation 4. Generation 2 requires a source sequence of at
least 400; generation 3 requires at least 500; generation 4 requires at least 600. Every source sequence must be
positive and lower than the target sequence. These are same-generation updates;
the packer and appliance reject cross-generation update paths. Move older
installations to 0.6 through the documented fresh-disk and validated-backup
migration path.

The version string is informational; the strictly increasing numeric sequence
is the anti-replay control. The packer rehashes each payload while writing so a
concurrent source change fails the build. Its output is synchronized before
atomic replacement. The release manifest and actual candidate identity must
agree; changing only a bundle's version label is insufficient.

The engineering validation signer is explicitly a test identity. Its private
key is excluded from deliverables. An operational publisher must own and retain
its own offline signing key, public-key deployment, revocation process, and
release authorization. This repository does not provide a hosted update feed or
claim an independently audited publisher PKI.

## Encrypted backup contents

A configuration backup uses `.aegisbak`. Its plaintext is a bounded allowlist of
configuration files, protected by AES-256-GCM. A fresh 128-bit salt and 96-bit
nonce are generated for every export. PBKDF2-HMAC-SHA256 derives the encryption
key from a 12–256-byte passphrase using 600,000 iterations. The format header,
KDF parameters, salt, and nonce are authenticated along with the contents.
Wrong passwords, modified ciphertext, altered headers, and unsupported KDF
parameters fail before any restoration is staged.

The encrypted backup includes:

- Committed controller policy, provider configuration, feedback, and bounded
  retained context.
- Selected IPv4 and IPv6 country CSV databases with their validated metadata.
- Inspection CA certificate/private key, referenced VPN private/preshared keys,
  and persistent adaptive pattern/outcome memory.
- Confirmed physical-interface and management settings.
- The shared administrator password hash and private API credential.
- Management certificate and private key, when present.
- Provider CA certificates and only the credential variables explicitly named
  by configured providers.
- Managed detection sources, active and previous rule versions, source bytes,
  category/SID selections, and the actual installed sensor rules.

Provider values are read from the protected provider-secret file and configured
environment variables; unrelated process environment is never exported.
Restored provider CAs are relocated into controlled per-provider paths. The
credential variable names pass the same provider validation that rejects loader,
proxy, shell, and other process-control environment variables.

The encrypted backup is at most 768 MiB, with at most 360 MiB of original
source files. These bounds cover two separately limited 128 MiB geographic
databases and the remaining security configuration. No archive can introduce arbitrary filenames,
symlinks, device nodes, executable files, or update trust keys. Certificates and
private keys are parsed and checked for a match before restoration. Provider CA
certificates are parsed as trust anchors. The detection index and bounded rule files are checked together, including
source/effective digests and derived rule selections. IPS-enabled policies require
their installed rules; restoration never silently disables inspection. Live
staging and service startup use the isolated native Suricata validator.
Certificate lifetime, peer identity,
and connection trust remain the responsibility of actual TLS use; a syntactically
valid restored certificate is not automatically trusted by browsers.

Unconfirmed policy/network transactions cannot be exported as committed
configuration. Temporary containment, pending policy changes, and inference
reservations are cleared during export/restore so old actions are not resurrected.
Restore also clears transient sensor observations and expires historical active
or pending proposals. A backup from a lab or another appliance cannot supply
fresh native evidence for live AI enforcement. Adaptive pattern memory and
operator feedback remain available, subject to new native observations.
The passphrase is never saved in state or audit. Losing it prevents decryption;
the appliance has no recovery key for an encrypted export.

## Restore transaction

Restoration first decrypts and validates into a separate private directory. It
reports which classes of configuration are present, without displaying private
keys or provider secrets. A live restore additionally requires its selected
management NIC identities to exist on the target appliance. Moving a backup to
unrelated hardware requires a deliberate interface-remapping workflow.

Applying the staged restore stops the state writer and takes the writer,
network, and credential locks for both directories. It revalidates every staged
file digest and checks that the administrator credential has not changed since
staging. Linux `renameat2(RENAME_EXCHANGE)` swaps the complete controller
directory atomically. An unsupported filesystem fails without using a sequence
of unsafe partial file copies.

The previous directory remains available for rollback. A private journal records
both directory identities before the exchange. Startup can determine whether an
interrupted exchange happened. Rollback similarly records its intent before the
reverse exchange, so a crash on either side of the swap can be reconciled by the
recorded directory identities. A 480-second startup deadline is recorded before
the exchange to cover network, sensor and full antivirus database preparation.
After the owned service startup returns ready, one fresh 120-second independent
health window begins. Service restarts cannot renew either allowance, and an
interrupted exchange retains its original startup deadline. Older pending
restore journals keep their existing deadline. A reboot, expired startup bound
or expired health window before confirmation restores the previous directory,
with state writers stopped.
If the administrator rotated the password after the restore, rollback preserves
that newer credential instead of silently resetting it. Successful independent
health confirmation commits the restoration. Retention is bounded to the current
transaction and one previous directory; older restore directories are removed
after confirmation or rollback.

The restored directory begins a new audit chain identifying the restore. The
previous full audit remains in the retained previous directory until it is
superseded. Independent long-term audit retention still requires an external
collector. Backups and update bundles do not provide HA or uninterrupted
forwarding while rebooting or restarting network services.

## Code and verification

- `src/updates.rs`: binary bundle verification, private chunk transfer, slot
  staging, sequence protection, boot transactions, and health reconciliation.
- `src/backup.rs`: authenticated encryption, typed content validation, credential
  and certificate handling, atomic restore, and recovery journal.
- `scripts/pack-update.py`: offline Ed25519 key generation and bundle creation.
- `appliance/validation/update-lifecycle-check.py`: disposable QEMU acceptance
  of authenticated uploads, backup/restore, successful signed activation, and a
  signed candidate whose kernel deliberately fails to load. The fixture keeps
  serial hardware disabled and uses HTTPS without keyboard input.

Unit tests exercise actual signature verification, changed payload rejection,
unsafe paths, bounded transfers, sequence/generation checks, candidate boot
identity, failure recovery, actual AES-GCM authentication, wrong passwords,
certificate/key mismatch, provider secrets/CA restoration, directory exchange,
writer exclusion, changed credentials, and interrupted transaction recovery.
Final image/HTTP/boot results are recorded separately; a local unit test does not
establish power-loss behavior on every filesystem or physical device.

The guest lifecycle harness requires an image containing the matching public
trust anchor and an offline signing key kept outside the image. It creates a
temporary disk, installs without interaction, rotates the administrator password,
restores an encrypted backup, stages a successful signed candidate, and attempts
a signed candidate with an invalid kernel. Candidate fixtures reuse the baseline
controller binary with a distinct protected release identity; they are acceptance
fixtures, not published product releases.

```sh
python3 appliance/validation/update-lifecycle-check.py \
  --tool-root /path/to/appliance-validation-tools \
  --image-dir /path/to/frozen-image \
  --signing-key /secure/matching-validation-publisher.key \
  --output /path/to/results \
  --firmware bios
```

Run with `--firmware uefi` for the OVMF gate. The JSON result identifies the exact
ISO, initial initramfs and candidate bundle hashes. The harness removes its
temporary disks and never copies the private signing key or passwords into the
report. A failure preserves bounded maintenance status and a sanitized console
capture for diagnosis.

## 0.3 engineering artifacts and trust continuity

The 0.3 images identify release sequence **300** and include a newly generated, explicitly named `aegis-engineering-validation-0-3` public test key. The private test signer is not shipped. These artifacts do not constitute a signed upgrade from the earlier 0.2 test key: the prior private signer was not retained. Operators must provision their own controlled trust and sign their own image bundles for a durable upgrade chain. This release's native update tests derive fixture sequences 301 and 302 from the actual protected baseline identity; those fixtures are not published product releases.

The Buildroot-base 0.3 image preserves the verified 0.2 source-built kernel, Suricata, libraries and bootloaders, with enumerated controller/overlay replacements. Its incremental build report identifies every replaced record and verifies every other record remains byte-identical. The supplied source tree also contains the updated normal Buildroot recipe; a fresh full Buildroot rebuild was not performed for 0.3.
