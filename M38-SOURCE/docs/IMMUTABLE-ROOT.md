# Immutable operating system and qualification boundaries

AEGIS 0.6 uses a real compressed, read-only SquashFS filesystem for the operating
system. The kernel, a small bootstrap initramfs, and `rootfs.squashfs` form one
versioned boot slot. Configuration, credentials, GeoIP uploads, engine state and
logs have explicit writable locations; they do not overlay operating system
executables. The release sequence is 600 and the state compatibility generation
is 4.

## Boot and storage

The bootstrap contains the expected SHA-256 of its root payload. Before starting
networking or loading persistent policy it locates the selected medium, hashes
the complete root image, checks the embedded digest, mounts SquashFS read-only,
and transfers control to the verified `/init`. Installed boots require an
explicit `a` or `b` slot and exactly one `AEGIS_BOOT` filesystem. Optical boots
accept only a root payload matching the bootstrap digest. Missing, ambiguous,
modified or mismatched payloads leave services stopped. A failed one-attempt
trial boot reboots into the previously confirmed slot.

The early mount is checked again before normal service startup. The installation
status API reports the observed root filesystem, mount options, layout marker and
strict bootstrap receipt. `verified_at_boot` is true only when those observations
agree. It does not mean that the application has rehashed the root on every API
request.

| Location | Purpose | Mutability |
| --- | --- | --- |
| `/` | Programs, support files, immutable factory identity | SquashFS, read-only |
| `/run`, `/tmp`, `/root`, `/etc/netns` | Runtime files and local administrator scratch | Explicit volatile mounts |
| `/dev/shm` | POSIX shared memory for unprivileged native engines | Root-owned tmpfs, mode `1777`, `nodev,nosuid,noexec` |
| `/var` | Runtime service directories and logs | Volatile, `nodev,nosuid,noexec` |
| `/var/lib/aegis` | Controller state and separated extension state | Installed ext4 state volume, or explicitly labelled live memory |
| `/var/lib/dhcpcd` | Persistent DUID and delegated-prefix lease state | Link into `/var/lib/aegis/advanced/dhcpcd-state` |
| `/run/aegis/boot/slots/a` and `slots/b` | Complete A/B kernel, bootstrap and root payloads | Managed boot volume; never a writable OS overlay |

New installation requires exactly one eligible blank disk of at least 4 GiB.
The GPT layout provides a 64 MiB EFI system partition, a 2 MiB BIOS boot area,
a 1 GiB boot filesystem and the remaining space for state. A blank disk is not
selected if other candidates make the result ambiguous. Occupied disks and
incompatible legacy installations remain preserved. Full inspection with
ClamAV, Suricata and TLS proxying should be provisioned with at least 8 GiB RAM;
actual throughput and storage retention must be sized from the deployment's
traffic and object-size limits.

The shared-memory mount is created and its protection flags are checked before
any engine starts. A devtmpfs mount by itself does not provide this filesystem.
An intermediate native run exposed the missing mount when Squid reached its
shared-memory initialization after ClamAV had loaded its complete database;
the fix belongs to the common OS init used by both build paths.

On an explicitly installed boot, ext4 may replay its journal before the selected
slot is hashed. This is necessary to recover completed transactions after an
unclean shutdown. Incompatible optical-media inspection instead uses
`ro,noload`, because its preservation contract forbids even journal writes. The
Linux documentation explains both behaviours and the consistency cost of
skipping recovery.

## Updates and older installations

Generation 4 update bundles require all three payloads. Both the Python signing
packer and the receiving Rust updater verify that the bootstrap's regular,
unique digest record pins the exact signed `rootfs.squashfs`. Bounded gzip/newc
parsing rejects duplicate pins, symlink pins, concatenated archives and malformed
records. The updater stages a complete inactive slot before arming the existing
one-attempt A/B trial and confirmation workflow.

Generation 3 installations are not silently rewritten into generation 4.
The supported migration path is an encrypted backup from the old installation,
a separate eligible blank-disk installation of 0.6, and typed backup import.
New features default to disabled during migration. The old installation remains
available for recovery. A signed in-place generation 3 to generation 4 image
update is not qualified by this release.

S40 stops the controller before stopping owned UTM, QoS and advanced-network
resources. It performs the same ownership cleanup on startup before changing
physical or logical interfaces. Ownership conflicts stop the network transaction
before renames. Generation 3 frozen qualification fixtures deliberately skip the
generation 4 extension command.

Forwarding remains held while the actuator initializes native services. The
supervisor allows a bounded 300 seconds for a control RPC that proves both the
root peer and the exact current child PID. A stale socket pathname is not a
readiness signal. A separate forwarding guard covers subsequent supervised
restarts. Network configuration confirmation begins with a fresh bounded window
when native service initialization completes. Each readiness RPC retains its
short deadline; this startup allowance does not renew an already applied
network transaction. The independent installation and update test harnesses
allow 420 seconds to observe a cold boot, including kernel and installation
work before native service initialization.

## Trust boundary

The root hash is checked within the existing boot-chain trust boundary. Secure
Boot enrolment and firmware authentication are not implemented by this change.
The status API therefore reports `secure_boot_verified: false`. The image also
does not provide continuous block verification and reports
`continuous_block_verification: false`. An attacker who can replace both the
bootstrap and its trusted expected digest is outside the protection supplied by
this design. A future dm-verity deployment must authenticate its root hash through
an independently trusted boot chain; adding a hash tree alone does not establish
that trust.

## Kernel ownership requirement

The expanded appliance kernel is identified as `6.12.117-aegis06.1`. Its
catalogued AEGIS-local patch applies `IFLA_IFALIAS` during the same
`RTM_NEWLINK` operation that creates a managed interface. The controller records
a unique ownership alias before sending the request and requires exact native
readback before configuring or recovering that interface. The unmodified
6.12.117 creation path accepts the alias attribute but does not install it;
strict ownership checks correctly reject that result.

The patch installs the alias after registration, before link configuration and
the operation's final acknowledgement. Errors use the existing registered-device
unregistration path. The guarantee concerns completion of the operation and
subsequent RTNL-serialized reads; registration notifications can precede alias
installation. This is an AEGIS patch, not an upstream backport.

Both build paths verify the patch bytes and exact before/after source digests
from `appliance/buildroot/board/x86_64/kernel-patches.json`. The engineering
builder checks every original archive member before an incremental rebuild;
Buildroot applies the same patch through its configured global patch directory
and verifies the resulting source before compilation. The source image manifest
includes that verification. `tests/native-advanced-alias.sh` checks actual
creation/readback, duplicate preservation, invalid-alias rejection without a
residual device, and exact-identity cleanup in a disposable guest namespace.
The oversized-alias case is rejected by the pinned iproute2 parser before a
netlink request is sent; it does not claim to test the kernel's oversized
attribute handling.
Successful compilation alone does not qualify these runtime behaviors.

## Build provenance

Two build paths remain deliberately identifiable:

* `scripts/build-appliance.sh defense` builds the expanded appliance from pinned
  Buildroot source recipes, including Suricata. The post-image step converts the
  full target archive into SquashFS plus the small bootstrap and writes a source
  image manifest. Configuring these recipes is not a completed source-image
  build or runtime qualification.
* `appliance/validation/build-initramfs.py` builds an explicitly labelled
  engineering image using verified Debian package contents and the separately
  built Linux 6.12.117 AEGIS kernel. Package archives are matched to a verified
  Debian signed index and extracted without running distribution maintainer
  scripts. The image manifest identifies this mixed provenance; it is not
  labelled as a Buildroot source image.

The engineering builder also supports a narrowly scoped source-built Squid
replacement. Its manifest must identify exactly the Squid executable and three
native helpers, bind their hashes to the verified Debian source identity and
local patch, preserve the required TLS/ICAP/cache configuration, and include an
actual rotation-signal probe for the same executable. Symbolic-link traversal,
unexpected destinations, set-ID programs and mismatched files are rejected
before image assembly. The replacement manifest, patch, signed-source receipt
and native feature report are kept inside the image alongside the original
package notices. This distinguishes a locally rebuilt engine from the original
signed binary package; neither provenance record implies native runtime
qualification by itself.

The public kernel builder rebuilds the selected modules against the exact kernel
configuration and verifies their hashes when the image is assembled. Its
configuration enables native nftables/NFQUEUE inspection, HTB and FQ-CoDel,
ingress/IFB redirection, flower classifiers and packet actions, VLANs, VRFs,
WireGuard, IPIP/GRE/SIT/VXLAN, connection accounting and the required storage and
firmware drivers. A configuration check proves selected symbols; real packet
and firmware tests provide the separate runtime evidence.

## Evidence and scope

The resumed 0.5 reports under `docs/validation/m05-resumed-*` bind their results
to the original input hashes. They close the frozen source native suite,
engineering BIOS installation/persistence and legacy preservation, and source
UEFI installation/persistence gates. Their passing outcomes do not qualify a
different 0.6 image.

For each 0.6 artifact, preserve its build manifest and checksums together with
the exact-artifact BIOS/UEFI installation reports and native diagnostic reports.
The read-only-root probe alone covers live root behaviour, not disk persistence.
Native tests run in disposable QEMU guests and dedicated child namespaces; a
successful compiler or configuration-parser check is not packet-path proof.
Failure reports are retained alongside subsequent corrected runs.

## Primary references

* [Linux 6.12 SquashFS documentation](https://docs.kernel.org/6.12/filesystems/squashfs.html)
* [Linux 6.12 ext4 mount and recovery semantics](https://docs.kernel.org/6.12/admin-guide/ext4.html)
* [Linux 6.12 dm-verity trust and verification model](https://docs.kernel.org/6.12/admin-guide/device-mapper/verity.html)

