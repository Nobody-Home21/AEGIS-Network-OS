# ISO installation and live configuration

The ISO defaults to **Live**. A unique readable AEGIS configuration is loaded through a read-only ext filesystem with a RAM-backed OverlayFS for session changes. Live recognizes the native state volume and the conventional `/var/lib/aegis/controller/state.json` layout. If no usable configuration can be identified, Live starts with defaults. Selecting a disk and then declining installation limits live discovery to that disk.

Choose **Install AEGIS** to inspect an existing disk. The console shows installed and ISO versions for eligible installations. Type the displayed action and disk name.

| Local choice | Disk operation |
| --- | --- |
| `UPGRADE sda` | Higher OS version and release sequence, compatible state generation. Reuse the existing boot partition and preserve state. |
| `REINSTALL sda` | Identical release identity. Replace the OS payload and preserve state. |
| `ERASE sda` | Zero every addressable logical sector on that disk, recreate the factory GPT and filesystems, install with defaults. |
| Enter, timeout or invalid input | Continue Live. |

An ext filesystem that reports errors or needs journal replay is left for recovery. Boot the installed OS and shut it down cleanly before retrying.

An in-place install requires matching boot and state labels on one disk, a completed installation receipt, readable A/B metadata, and no pending update. The installer writes the inactive OS slot, checks the copied files, then atomically changes the confirmed boot selector. The former OS slot remains on the boot partition. After success, remove the ISO and boot the disk. An interrupted inactive-slot copy can be retried. An older ISO, incompatible state generation, or unrecognized layout offers Live and the explicitly confirmed clean installation.

The clean installer retains the existing disk range of 4 GiB to just under 2 TiB, fixed writable disks and 512-byte logical sectors. Install on a single entirely zero-filled eligible disk retains automatic provisioning. Multiple disks require local selection in the interactive installer. Additional AEGIS labels on another disk prevent installation because installed boot resolves labels globally. Zero filling addresses logical sectors exposed by the device. Hardware remapped sectors and SSD over-provisioning are outside its scope.

Release 0.4 uses state compatibility generation 2. Older generation-1 update
validators therefore reject a 0.4 signed image before staging it; a cross-version
0.3-to-0.4 A/B state migration is not offered by this release. Same-generation
updates retain their normal authenticated A/B flow. Legacy backup import is a
separate typed validation/migration path into a fresh 0.4 installation; newly
exported generation-2 backups cannot be restored by a generation-1 controller.

For a fresh-disk migration from 0.3, export an encrypted backup from the running
old appliance first. Power it off and detach its system disk while retaining
that disk for recovery, then attach one eligible blank replacement disk and
boot the 0.4 ISO. Existing `AEGIS_STATE` storage takes precedence over blank-disk
discovery, so leaving the old system disk attached is not the fresh-install
path. After automatic installation, remove the ISO, boot the new disk, and use
the inspected restore workflow in [UPDATES.md](../../docs/UPDATES.md). The restore
must pass current validators and hardware-identity checks. It restores the
backed-up administrator credential and network settings, so reconnect using
those values and complete the displayed confirmation flow.

The authenticated, read-only `GET /api/system/installation` endpoint reports:

- BIOS or UEFI, live media or installed disk, and the actual running A/B slot.
- State and boot mount sources, filesystems, read-only flags, capacity and block
  device identity checks.
- The committed installation record and exact installed initramfs hash.
- Booted and installed last-good release identities, their compatibility
  decision, and an explicit indication when the old installation was preserved
  while this session uses fresh RAM state.
- Installer phase, progress, candidate counts and the reason installation was
  skipped or failed.
- Bounded disk geometry observations. Geometry alone is never labelled proof
  that a disk is blank or safe to overwrite.

The API declares persistent controller storage only when `/var/lib/aegis` is an
unambiguous, writable ext4 mount of the whole state filesystem, its source is a
real block device matching the mount's major/minor identity, and the controller
directory resolves beneath `/var/lib/aegis/controller`. A success message or
installation marker alone cannot satisfy these checks. Lab mode reports its
selected host-directory mode and does not inventory host disks.

During unattended startup, `/run/aegis/install-status.json` is atomically
replaced at discovery, full-disk blank verification, media verification,
partitioning, filesystem creation, payload copying, bootloader installation,
commit and completion. Blank-verification percentage describes that phase;
the final completion phase is 100 percent. The local VGA display shows progress
while services are starting. The authenticated console information also states
whether a disk state mount is present and whether this boot used installed media.

No web endpoint writes arbitrary disks. To install from a live appliance with
no eligible target, attach exactly one intended blank disk and reboot from the
ISO. There is no installation wizard or credential prompt. A partial prior
installation is preserved for inspection; its nonzero disk is never treated as
a new blank target.

## GPT disk layout

Both BIOS and UEFI boot paths are installed regardless of which firmware booted
the ISO. The layout is:

| Partition | Size | Purpose |
| --- | ---: | --- |
| EFI system partition | 64 MiB | FAT32, standard `EFI/BOOT/BOOTX64.EFI` fallback path. |
| BIOS boot partition | 2 MiB | GRUB embedded BIOS loader. |
| `AEGIS_BOOT` | 256 MiB | ext2; independent A/B kernel/initramfs directories and GRUB state. |
| `AEGIS_STATE` | Remaining space | ext4; persistent configuration, credentials, certificates and audit. |

The 64 MiB EFI partition is deliberate: forcing FAT32 onto the previous 32 MiB
candidate produced too few clusters for firmware recognition. The OVMF cold-boot
gate exposed that error; the larger partition uses a valid FAT32 geometry.

The boot partition uses a plain, non-checksumming filesystem for GRUB environment
writes. Runtime mounts use `nodev,nosuid,noexec`; boot code is loaded by firmware
and GRUB, not executed by Linux from this mount. The writable state mount also
uses `nodev,nosuid,noexec`.

This boot contract locates the boot filesystem by its `AEGIS_BOOT` label. Boot
with one installation attached; cloned or multiple volumes sharing that label
are outside the qualified firmware configuration. The OS refuses remote
management when it detects ambiguous boot/state storage, but that later check
does not make the firmware's initial label search unambiguous. Detach a cloned
disk before a qualification run or recovery boot.

The installer verifies kernel/initramfs hashes before disk initialization and
after copying, installs GRUB, synchronizes data, and commits `installation.json`
only after the boot payload and state filesystem exist. It leaves the installed
boot and state filesystems available to the running appliance. Remove the ISO
and boot the disk to use the installed path.

## A/B selection and recovery

The mounted boot filesystem is `/run/aegis/boot`. Slots `a` and `b` are fixed
directories below `slots`, each holding `vmlinuz` and `initramfs.gz`. New installs
populate slot `a`; an updater prepares the inactive slot.

Two independent GRUB environment blocks separate the persistent last-good
selection from one-shot trial state:

- `grub/good.env` contains `aegis_good=a|b`.
- `grub/trial.env` contains `aegis_pending=a|b` and `aegis_tries=1|0`.

GRUB imports only these whitelisted variables. It consumes the one attempt
before loading a candidate kernel. An unconfirmed candidate therefore returns
to the last-good slot on the next boot. An immediate kernel/initramfs load error
tries the last-good slot in the same GRUB invocation. Corrupt trial metadata
cannot overwrite the separate good selector.

The fixed root-only helper accepts `arm a|b`, `confirm a|b`, or `clear`. It requires
the appliance marker and a mounted dedicated boot filesystem, rejects arbitrary
paths and unsupported operations, rejects arming the running slot, and confirms
only the slot named in the actual kernel command line. It writes a complete new
environment block, synchronizes it, atomically renames it, and synchronizes again.
The updater independently verifies signatures, compatibility, release sequence,
payload hashes and health before invoking the helper.

A trial that hangs still requires a watchdog or reset to reach the fallback
boot. `panic=10` reboots kernel panics; that is not a general guarantee against
all hardware/firmware hangs. Full power-loss qualification and secure/verified
boot are separate release gates. Signed update validation does not turn an
unsigned firmware boot chain into Secure Boot.

## Reproduction and scope

The source-built Buildroot ISO and the separately labelled Debian-kernel
engineering ISO use this installer and boot contract. Build and boot evidence
must identify the exact artifact and firmware mode exercised.

`installer-boot-check.py --firmware bios|uefi --verify-state` uses disposable
QEMU disk files, no host mounts or devices, and no startup keyboard input. It
checks data preservation, partition/payload integrity, disk-only boot, shared
password persistence, and ambiguous targets. It also checks the installation API
on both the initial ISO boot with mounted disk state and the subsequent disk-only
boot, including writable block-device identity, installed payload hash, slot and
real sysfs disk size.

Use the explicit `--vcpus 1` validation option for one-vCPU, single-thread TCG
qualification; reports record the CPU model, count, acceleration, thread mode
and memory. The historical two-vCPU default remains available. An earlier
parallel TCG attempt produced pre-userspace CPU1 timer/RCU stalls; its retained
failure is separate from controller or installation assertions. These emulation
runs do not qualify SMP scheduling or physical-machine performance.

Adding `--verify-topology` confirms a static management bridge and VLAN through
the real HTTPS network API before the cold boot. The harness checks actual kernel
bridge membership, VLAN tag and parent, and management addressing again after
booting only the installed disk and after reusing that disk from matching-release
media. Adding `--legacy-iso <older-ISO>` exercises the incompatible-media guard:
the older installation receives a distinct saved password, the newer ISO runs a
fresh RAM session with a real service restart, every byte of the old disk remains
unchanged, and the original disk subsequently boots with its original password.

Network startup announces each assigned IPv4 address from its current L3 owner
using the existing BusyBox `arping` applet: one unsolicited frame with a
one-second deadline. This refreshes peer neighbor entries when the same address
moves between a bridge and a physical MAC, including rollback. An addressed
interface without carrier gets a volatile, per-interface pending marker; the
independent monitor reconciles it when carrier returns, including a transition
that occurred during startup. Disconnected links do not trigger a retry loop.
Both retained appliance profiles already contain the applet, and the full
Buildroot configuration explicitly enables it.

`services-topology-check.py` boots the unmodified product ISO and attaches a
separate read-only diagnostic CD. Authenticated HTTPS changes exercise the real
services/network supervisor, explicit rollback and bridge traffic. Native DNS,
DHCP, cache and nftables packet assertions run inside an isolated guest network
namespace; they do not modify host networking. Each report binds the ISO,
controller, diagnostic script, packet helper and policy fixtures by SHA-256.
Product DNS is queried over TCP through the virtual LAN. A separate temporary
veth client proves UDP responses, the exact record and TTL through the actual
API-created product bridge, then removes its interfaces and namespace before
rollback. Earlier libslirp UDP-forward timeouts are preserved as unresolved test
transport observations; they are not counted as successful UDP qualification.
These service/protocol tests do not establish Suricata/NFQUEUE detection efficacy,
which requires a separate packet-inspection gate. Logical renaming, automatic
deadline rollback, hardware and throughput require their own evidence.

`milestone-image.py` constructs the 0.4.0 images from the exact reviewed 0.3.1
profile hashes. It replaces an enumerated AEGIS controller/boot-script overlay,
retains the base kernel, other ELF userland and public update trust, and records
every changed or added initramfs entry. Its separately audited DNS fixture
replacement removes only the obsolete `dhcp-leasefile` configuration directive
from each known embedded copy. The supervised launcher chooses the lease path;
dnsmasq configuration-file options otherwise override command-line options.
The builder rejects any additional fixture change. The engineering profile adds the matching
pinned Debian kernel's VLAN, bridge, GARP, MRP, STP and LLC modules and regenerates
their dependency indexes in a private staging directory. The source profile
verifies that VLAN, bridge, STP and LLC are already built into its retained
kernel. ISO bootloader payloads remain byte-identical. Reports explicitly identify
these artifacts as incremental images; they are not new full Buildroot builds
and do not create a newly trusted signed update bundle.

`bootloader-ab-check.py --firmware bios|uefi` then authenticates at the VGA
console and exercises trial consumption, unconfirmed reset fallback, invalid
kernel fallback, slot confirmation, helper restrictions and corrupt trial
metadata. It validates the boot layer; the signed update engine has separate
cryptographic and integration tests.

Firmware tests use SeaBIOS and OVMF. Passing them does not establish qualification
on physical machines or VMware ESXi. The deployment profile and any remaining
hardware gates must be stated in the release report.
