# AEGIS appliance build and deployment

## 0.6 immutable UTM profile

The 0.6 implementation uses release sequence **600** and state generation **4**.
The new boot profile mounts a hash-checked SquashFS root read-only and keeps
configuration, engine databases and writable runtime state on separate mounts.
The installer requires an eligible blank disk of at least **4 GiB**; use at least
**8 GiB RAM** for the complete proxy/antivirus engineering profile. Capacity and
traffic sizing still require measurements for the intended deployment.

See [IMPLEMENTATION-0.6.md](IMPLEMENTATION-0.6.md) for the integrated firewall,
GeoIP, QoS, TLS/antivirus, adaptive response and operational-service behavior,
and [IMMUTABLE-ROOT.md](IMMUTABLE-ROOT.md) for the boot integrity boundary. The
three completed [frozen 0.5 gates](VALIDATION-0.5.md) remain evidence for their
recorded inputs. They do not qualify a changed 0.6 image. New native tests and
their exact image/controller hashes are recorded separately under `docs/validation`.
The expanded Buildroot recipes and an engineering image assembled from verified
native packages are separate build products; an engineering package closure does
not establish a completed full Buildroot source build.

Current service operation is documented in [Service controls in 0.6](SERVICE-CONTROLS-0.6.md): DHCPv4 and DHCPv6 have separate managed engines, master switches and lease files; RA has an independent master; disabling retains settings. Optional services remain off until configured and enabled. The unified service view distinguishes configured, enabled and observed running state. These current controls supersede the older service-disable, shared-family and DNSSEC limitations in the retained 0.5 guidance below.

Generation-4 signed updates require the kernel, bootstrap initramfs and pinned
SquashFS image. To move from generation 1, 2 or 3, preserve the old disk, install
on a separate eligible blank disk and import a validated encrypted backup. Refer
to [UPDATES.md](UPDATES.md) before installing. The earlier profile descriptions
below are retained as historical guidance for the 0.5 images.

## Delivered image and scope

The frozen historical release is **0.5.0**, release sequence **500**, state compatibility generation **3**. It adds static routes and observed neighbors, explicit bridge VLAN admission, independent router DNS, typed DNS records and DHCP options. [CORE-NETWORK-0.5.md](CORE-NETWORK-0.5.md) is its core guide; the console/deployment workflows remain in [CONSOLE-NETWORK-0.4.md](CONSOLE-NETWORK-0.4.md). Its artifact evidence is in [VALIDATION-0.5.md](VALIDATION-0.5.md).

The **BIOS/UEFI engineering appliance ISO** boots and installs automatically, runs the actual Rust controller and nftables/dnsmasq services, and offers a VGA login prompt plus HTTPS management. It uses a pinned Debian kernel and an initramfs root. An installed system keeps its administrator credential, interface settings, TLS material, policy and audit on a separate persistent state filesystem. Its root is reconstructed from initramfs at boot; it is not a verified or immutable root.

The separate **source-built Buildroot profile** is pinned to Buildroot 2026.08.2 and Linux 6.12.117. It produces a BIOS/UEFI installation ISO using the same unattended installer and A/B boot layout. The 0.5 images are audited incremental replacements in the exact recorded 0.4 bases. The engineering profile retains its Debian kernel and adds the matching bridge utility and nftables bridge metadata module. The source profile rebuilds Linux 6.12.117 with bridge VLAN filtering and nftables bridge support under a distinct 6.12.117-aegis05 ABI, replacing all selected modules together. That kernel uses recorded GCC 14.2 / binutils 2.44 inputs instead of the original Buildroot GCC 15.3 / binutils 2.45.1; the userland remains the recorded Buildroot base. This release does not claim a fresh full Buildroot or distribution rebuild. The runtime boots an initramfs; the separately generated SquashFS file is an auxiliary build output, not the mounted or verified runtime root. Configuration success alone does not establish a bootable source image.

Signed update verification, one-attempt A/B boot selection and health confirmation are implemented; their release gates, generation boundary and key ownership are described in [UPDATES.md](UPDATES.md). VLAN and bridge creation use validated configuration transactions with rollback. This engineering release has no production qualification, Secure Boot chain, HA, transparent bridge inspection or automatic general-purpose IPS signature feed.

### Retained historical build and validation evidence

The **0.3.1** hotfix, release sequence **301**, corrected same-origin HTTPS requests using HTTP/2 in both the lab server and unprivileged appliance web frontend. Its source suite, all 57 final release-binary protocol checks and both strict image audits passed. Each final 0.3.1 ISO also passed **26 appliance checks and 57/57 verified-TLS protocol checks**, with no failures, through its actual frontend and typed actuator IPC. Those final-image runs used the default BIOS entry, two NICs and diskless QEMU with serial disabled. [HTTP-ORIGIN-HOTFIX.md](HTTP-ORIGIN-HOTFIX.md) records those exact image hashes, results, limits and deployment choices. The broader reports in [VALIDATION.md](VALIDATION.md), including UEFI, persistent installation, signed-update/restore, packet and model campaigns, remain historical 0.3 evidence for their original hashes; they were not rerun for the 0.3.1 hotfix.

The 0.3 Buildroot-base image was an audited incremental controller/overlay update on the verified 0.2 kernel and userland. The 0.3.1 images used a further scoped replacement of the controller and protected release metadata in the exact recorded 0.3 initramfs; the Buildroot-base image-kind label was updated too. Their strict audits verified the retained kernel, remaining userland, public update trust and byte-identical bootloader files. Only the initramfs and its checksum changed among ISO regular-file payloads. Construction preserved each profile's original layout convention and replayed its boot layout, regenerating the surrounding ISO metadata. That hotfix was not a fresh full Buildroot or distribution rebuild. These historical audits do not stand in for the 0.5 artifact checks.

## Unattended installation

Boot the ISO with BIOS or UEFI; Secure Boot must be disabled for this unsigned boot chain. No installer question, account wizard, console login, serial cable or keypress is required. The installer proceeds before the services start:

1. If there is an existing, unambiguous `AEGIS_STATE` volume, it validates the associated boot storage before reuse. Optical startup first checks that the installed last-good release matches the running media; a different or unverifiable release identity selects a fresh temporary live session while preserving the installed state.
2. If there is no existing installation, it examines eligible whole disks from 512 MiB to 2 TiB with 512-byte logical sectors, excludes mounted/removable/readonly targets, and verifies the entire candidate device is zero-filled.
3. If exactly one eligible blank target exists, it creates GPT partitions for a 64 MiB FAT32 EFI system partition, a 2 MiB BIOS boot area, a 256 MiB ext2 A/B boot filesystem and an ext4 state filesystem in the remaining space. Both GRUB boot paths are installed; the initial kernel/initramfs occupies slot `a`.
4. If no target qualifies, data is present, or several blank targets are ambiguous, it preserves those disks and starts in live mode. Installation status explains the outcome. Live state is lost on cold reboot.

A disk with preexisting data is never selected merely because it has no recognized partition signature. There is no automatic wipe or upgrade-overwrite mode. An ambiguous or damaged existing state volume is not silently replaced; remote management stays closed so a stored changed password cannot silently revert to the factory web credential. Local console recovery remains available. These choices let an installer run without questions while retaining a deterministic target-selection rule. Attach one blank intended target for an unattended persistent installation.

On completion, remove the ISO and boot the installed disk using the selected BIOS or UEFI firmware. The live session does not force a reboot while the web console is in use. The detailed disk-selection checks, state marker and reproducible installer gate are documented in [INSTALL.md](../appliance/validation/INSTALL.md).

### Existing installations and the 0.5 compatibility boundary

Attaching a 0.5 ISO does not overwrite installed A/B kernel/initramfs slots. A disk-first boot continues to run the installed version. On an explicit optical boot, matching-version media can reuse installed state. If its protected release identity differs from the installed last-good slot, or that slot identity cannot be verified, startup leaves the installed settings unloaded and starts a fresh RAM session with the fresh `admin` / `aegis` credential. The VGA console and **System → Disk & installation** identify this temporary, nonpersistent session. Service restarts retain that decision. Missing, ambiguous or unreadable boot/state storage remains a separate recovery error that keeps remote management closed.

Generation-1/2 updaters cannot stage a generation-3 image, so an in-place A/B migration from 0.3/0.4 to 0.5 is not supported. Export an encrypted backup, preserve and detach the existing disk, install 0.5 on a separate eligible blank disk and import through the current typed validators. Retain the physical NIC MAC identities. Generation-1/2 backups remain eligible for validation; new generation-3 backups require a compatible controller. Same-generation updates retain their authenticated A/B lifecycle under operator-provisioned trust. No trusted cross-generation update bundle is supplied.

### Historical 0.3.1 installation guidance

The following describes the earlier 0.3-to-0.3.1 transition. Its optical state-reuse guidance does not apply to the 0.5 compatibility boundary above.

Attaching the 0.3.1 ISO to an installed 0.3 system does **not** overwrite its A/B kernel/initramfs slots. A disk-first boot continues to run the installed version. An explicit optical boot can run the fixed controller while reusing the existing state, but the next disk-only boot still uses the old slots. An optical/live boot also lacks the installed `aegis.slot` identity required to stage an A/B update.

For permanent replacement, use an operator-signed bundle under deliberately provisioned operator trust, or export an encrypted configuration backup and install the fixed ISO on a separate blank disk before restoring it. Preserve and detach the original disk when using the latter path; keep the same NIC MAC identities so the saved interface mapping still applies. These migration steps are code-path guidance and have not yet been exercised as a complete 0.3-to-0.3.1 migration. The previous engineering private signer is unavailable, so no bundle signed under the old test key is supplied. See [the hotfix upgrade guidance](HTTP-ORIGIN-HOTFIX.md#existing-installed-systems) for the exact distinction and temporary browser recovery.

## Console and administrator access

No serial console or serial login is configured; the default login uses the local VGA display and keyboard on `tty1`. The machine stops at a login prompt, then opens an administrative shell after authentication. Kernel UART support does not enable a serial login by itself.

| Setting | Fresh-state default |
| --- | --- |
| Username | `admin` |
| Password | `aegis` |
| Console | VGA display and keyboard, `tty1` |
| Web service | Enabled automatically at boot |
| Web transport | HTTPS, port 8443 |
| Web ingress | Selected LAN interface only |
| Root account | Locked; `admin` has appliance administration authority |

There is no forced password-change screen. You can change the password through **System → System & policy** or the local `passwd` command. Both update the same private persistent hash; a password change revokes web sessions. Existing saved passwords are preserved when booting an installed state disk.

Browser sessions stay in tab memory, have a one-hour maximum lifetime and a 15-minute idle timeout, and are invalidated on logout or controller restart. The optional private API token remains separate for trusted automation. `aegis-console-info` shows the current addresses, mode and certificate fingerprint; an explicit option is needed to show the API token. A valid default credential permits administration from the reachable management network, so change it through **System → System & policy** when that network is shared or untrusted.

## Automatic interface defaults

NIC indexes mean the firmware/PCI device order recorded at first discovery, with numeric kernel indexes breaking ties. Mutable names such as `eth10` are not sorted lexically. Port identities are saved by their MAC addresses; renaming or kernel name changes do not change their saved roles. Duplicate MAC identities are rejected as ambiguous.

| Detected NICs | Assignment |
| --- | --- |
| One | NIC0 becomes `lan0`; management is enabled there. |
| Two or more | NIC0 becomes `wan0`; NIC1 becomes `lan0`. |
| Additional ports | Visible as `nic2`, `nic3`, etc.; disabled until configured. |
| No NIC | Local console recovery and loopback management; no forwarding or DHCP. |

WAN requests DHCP. LAN also requests DHCP first. If it receives a valid lease, that actual address and subnet become the effective management configuration. If no valid lease is available after the bounded startup attempt, LAN takes **192.168.0.1/24**. A rejected or expired lease triggers reconciliation. Pure DHCP ports keep a background client retrying when a server is initially unavailable, so a late or recovering server can restore service without a cable change. Successful clients handle renewal; unchanged leases avoid needless service restarts. Address updates and policy activation share a lock to prevent forwarding under a stale address policy.

**A LAN lease takes precedence over the fallback address.** Use `https://<assigned-LAN-IP>:8443` in that case. Otherwise use **https://192.168.0.1:8443**. The console reports the effective URL; you can also identify its MAC in the upstream DHCP server's lease list.

In fallback mode the default LAN DHCP pool is 192.168.0.100–192.168.0.199, with the appliance as gateway/DNS. When LAN is a DHCP client, its own DHCP server remains off, avoiding a competing server on the attached network. DNS forwarding can continue on that leased LAN. On a fallback-only network, use the appliance's DHCP lease or assign a client a suitable address such as 192.168.0.2/24.

Usable WAN and LAN subnets enable the generated LAN-to-WAN rule and IPv4 masquerade. A single-NIC system provides management and local services without pretending to provide an upstream routed path. If DHCP supplies overlapping WAN/LAN subnets, the primary management LAN is retained, the conflicting port is held down, forwarding is disabled and status reports the conflict.

## Manage physical and logical interfaces

Use **Network → Interfaces** in the web console to edit:

- Kernel interface name and friendly label.
- WAN, LAN or DMZ role; enabled state; MTU.
- DHCP, DHCP with fallback, static or disabled IPv4 mode.
- Static addresses and DHCP fallback address.
- DHCP-server selection on static/fallback LAN or DMZ.

Use **System → Web access**, or the **Web access** control on an interface page, for selected management interfaces, allowed source CIDRs, HTTPS port and the explicit **Allow WAN management** setting.

WAN access requires both explicit permission and selection of that WAN interface. An independent ingress firewall and a protected policy rule enforce this boundary before ordinary manual INPUT rules. A broad manual allow does not override the default LAN-only web setting. Management source CIDRs further restrict access on selected ports.

Saving a live network change schedules a controlled restart. The connection can close and the address, name or port can change. Reconnect, sign in, check the result and confirm before the displayed deadline, **120 seconds** after staging. An independently init-supervised monitor restores the previous settings if confirmation expires, application fails or the appliance reboots while a candidate is pending. Confirmed settings persist on the state disk. Lab mode validates and persists the effective policy and configuration without changing host NICs or services.

Hardware MAC identities cannot be invented, removed or changed through an interface edit. Missing ports remain visible; disable a port rather than deleting its identity. New ports appear disabled. Existing configurations from the previous two-port enrollment format migrate their saved MAC mapping and static addresses. Rename updates policy references while preserving manual rule order.

**Network → VLANs** creates tagged 802.1Q interfaces on an Ethernet or bridge parent, with VLAN IDs 1–4094. **Network → Bridges** creates software bridges with same-zone members and STP enabled by default. Members have layer 3 addressing disabled; addresses and services belong to the bridge. Logical interfaces have stable configuration identities, so renaming a parent or member does not lose its relationships. Validation rejects duplicate parent/tag pairs, loops, invalid membership, incompatible MTUs and unresolved dependencies.

For an existing static/fallback LAN, the bridge form can move its exact addressing, DHCP-server preference and management selection together. The backend transfers the corresponding firewall, DNS/DHCP and inspection references. An explicit form option moves VLAN children to the bridge; removing the bridge can perform the reverse transfer to a suitable former member. Pure DHCP or ambiguous transfers require explicit configuration rather than inferred address ownership. See [CONSOLE-NETWORK-0.4.md](CONSOLE-NETWORK-0.4.md) for the controls and constraints.

These controls do not implement stacked VLANs, per-port bridge VLAN/PVID filtering, bonding, tunnels, PPP sessions or dynamic routing protocols. Bridged peer traffic is not guaranteed to traverse routed firewall or IPS rules. Additional static-route and IPv6 address-distribution workflows remain future work. This appliance profile uses IPv4 for web management; selected static management interfaces must include an IPv4 address. Invalid, duplicate, overlapping or lockout-producing settings are rejected before restart.

## Local recovery and detailed service configuration

The local VGA shell remains available when a network change fails. For a pending network candidate, the same guarded recovery can be invoked locally:

```sh
/etc/init.d/S40aegis stop
aegis network-rollback --state-dir /var/lib/aegis/controller
/etc/init.d/S40aegis start
```

Ordinary firewall-rule changes have a separate 90-second policy confirmation window and retain the latest 16 prior policies. **Services → DNS server & client** configures listeners, upstream selection, cache, TTL and local A/AAAA records. **Services → DHCP server** configures pools, lease duration, gateway/DNS options and reservations; **DHCP leases** shows observed records. Live service candidates pass native dnsmasq configuration validation and use the 120-second restart/confirmation transaction. Custom pools remain saved while an upstream lease suppresses their server; explicit server disable removes the saved pool. Detection updates have their own validated candidate, activation and rollback lifecycle; see [DETECTION.md](DETECTION.md). Ordinary live firewall-policy saves do not change managed interface or service settings.

The router DNS client and LAN DNS server now have independent switches. Their default shared dnsmasq instance preserves DHCP-derived names. Client-only mode starts a separate loopback resolver; LAN-only mode excludes loopback. Both image profiles use an explicit `nameserver 127.0.0.1` resolver file. The source image previously had a dangling Buildroot resolver link; earlier libc-based resolution could still succeed, so this correction does not imply every previous DNS lookup failed. [CORE-NETWORK-0.5.md](CORE-NETWORK-0.5.md) describes records, forwarding, capability observations and dedicated-mode limits.

The DNSSEC field is present but unavailable in both shipped profiles. Both images lack `/etc/dnsmasq.d/trust-anchors.conf`, and the source profile's dnsmasq additionally lacks DNSSEC build support. Keep the field disabled; live native validation rejects enabling it before staging or restarting services. This configuration field is not evidence of working DNSSEC validation.

Persistent state is below `/var/lib/aegis`; controller configuration, network metadata, credentials, audit and policy history are private under `/var/lib/aegis/controller`. **System → Disk & installation** reports boot source, installer progress, device identity and actual state-mount durability; the installer record is `/run/aegis/install-status.json`. Client lease observations, effective network status and service PID files live in `/run/aegis` and are rebuilt at boot; DHCP server leases use `/var/lib/aegis/dhcp/leases`. State is bounded and uses synchronized atomic replacements; checksums and local audit are not signatures or independent tamper-proof storage.

The appliance root execution guard requires `/etc/aegis/appliance` to contain `AEGIS-DEDICATED-APPLIANCE`. The development launch defaults to lab mode and does not alter the workstation's firewall. Administrative credentials and an appliance marker do not replace physical or hypervisor trust.

## Certificates

Fresh state gets a self-signed management certificate. Its subject alternative names include the current selected management IPv4 addresses and 127.0.0.1. Verify the certificate fingerprint through the trusted local console before establishing browser trust. If DHCP changes the management IP, an automatically generated certificate is regenerated with the new address; an operator-provided certificate is preserved. Normal browser trust still requires your trusted CA or an explicitly trusted appliance certificate.

## Run the delivered ISO in QEMU

With QEMU installed and the ISO beside the extracted project:

```bash
./scripts/run-validation-vm.sh ../aegis-0.5.0-validation-x86_64.iso
```

The script creates `output/aegis-0.5.0-validation-disk.raw` as a sparse 1 GiB disposable VM disk if that file is absent and opens a VGA display. Its version-specific default does not reuse an older release's default disk. It attaches isolated QEMU user-mode networks. Their LAN DHCP server supplies 192.168.0.100; **https://127.0.0.1:18443** forwards to that leased LAN address. The script has no serial device and makes no host bridge, TAP, route or firewall change. Its networks intentionally restrict outside connectivity. The software-emulation profile defaults to one virtual CPU with single-thread TCG and 768 MiB RAM. `AEGIS_VCPUS=2`, `4` or `8` selects an explicit alternative; those counts are outside the final single-vCPU guest qualification recorded for this release.

To supply a different disposable raw disk path, pass it as the second argument. Existing files are preserved, and an installed disk is tried before the ISO; selecting an older disk can therefore boot its older release. The launcher does not perform an upgrade. To run without a disk, set `AEGIS_LIVE=1`; that boot does not preserve changes after a cold reboot. The packaged Debian Suricata binary uses SSE4.2; the launcher exposes a compatible CPU with `-cpu max`. The VM test allocation is 768 MiB, not a measured minimum memory requirement.

The convenience launcher uses BIOS. [VALIDATION-0.5.md](VALIDATION-0.5.md) distinguishes current BIOS, UEFI, disk-only and live-media evidence. Historically, the focused final 0.3.1 appliance checks used BIOS, with two NICs and no writable disk; the broader BIOS/OVMF and disk-only-boot scenarios were not repeated for that hotfix. For VMware, use [VMWARE-PILOT.md](VMWARE-PILOT.md), verify NIC ordering and CPU features, and record the exact environment. Driver inclusion and QEMU results do not qualify VMware or physical hardware.

## Buildroot build

Use a Linux build machine with a C/C++ compiler, make, rsync, cpio, bc, Perl, Python 3, patch, tar, gzip, xz, curl, file, flock and standard development utilities. Internet access is needed for the initial pinned source/dependency downloads. Allow substantial build disk space; building a toolchain and kernel requires far more storage than the final image.

From the project directory:

```bash
./scripts/build-appliance.sh configure
./scripts/build-appliance.sh core
```

The configuration-only command does not produce an image. `core` builds the full source appliance. Optional `defense` enables the Suricata package and NFQUEUE libraries. Inline inspection also requires an enabled IPS policy and reviewed operator-supplied signatures; startup rejects enabled IPS if its binary or rule file is missing. The default policy leaves IPS disabled. An installed Suricata binary does not imply general threat coverage.

Build that optional profile in its own directory:

```bash
AEGIS_BUILD_DIR="$PWD/output/buildroot-defense" ./scripts/build-appliance.sh defense
```

To relocate build work and bound parallelism:

```bash
AEGIS_BUILD_DIR=/srv/aegis-build AEGIS_JOBS=4 ./scripts/build-appliance.sh core
```

Buildroot's archive SHA-256 is pinned in the script. Linux's source hash is pinned in `appliance/buildroot/patches/linux/linux.hash`. Third-party package versions/hashes come from that exact Buildroot release; Rust versions are locked by Cargo.lock. Release updates require explicit review of those pins and regression testing.

Use a separate `AEGIS_BUILD_DIR` when switching between `core` and `defense`. Buildroot retains files from deselected packages, so the wrapper rejects profile changes in an already populated output directory. It also prevents concurrent builds from writing to the same output tree.

Expected completed-image outputs for the default core directory are below. A custom `AEGIS_BUILD_DIR`, including the defense example, retains the same `build/images` suffix.

- `output/buildroot/build/images/aegis-x86_64.iso`: unattended BIOS/UEFI installer ISO.
- `bzImage`: the source-built kernel.
- `rootfs.cpio.gz`: the runtime initramfs installed into an A/B slot.
- `rootfs.squashfs`: auxiliary filesystem output; it is not used by this boot contract.
- `SHA256SUMS`: local integrity checksums, **not a release signature**.
- `kernel.config` and `buildroot.config`: the complete resolved configurations used for the build, including the actual selected drivers and hardening options.
- `kernel-configuration-check.json`: required boot, packet, namespace, driver and hardening controls checked against the completed Linux configuration. A missing required control stops ISO packaging; this does not replace runtime tests.
- `BUILD-MANIFEST.json`: exact image, kernel, initramfs, controller and configuration hashes. It records a build, not a successful boot test.

The source package uses Buildroot's cargo package infrastructure to cross-compile the Rust service. Because it is a local source package, its configure step explicitly vendors the Cargo.lock dependencies using Buildroot's host Cargo; this initial step needs network access. Compilation and installation then run offline. Only the source manifest, license, Rust source and web assets are synchronized, preventing recursive copying of an in-repository build directory. Target images do not need a Rust compiler or Cargo.

The AEGIS package preserves the project's compact Cargo release settings: size optimization, link-time optimization and one code-generation unit. Suricata follows the selected target CPU; its upstream host-native CPU tuning is explicitly disabled. These settings are build inputs, not hardware qualification.

The firmware gates can test the actual source output without renaming it:

```bash
python3 appliance/validation/installer-boot-check.py \
  --tool-root /srv/aegis-validation-tools/debian-root \
  --image-dir output/buildroot/build/images \
  --iso output/buildroot/build/images/aegis-x86_64.iso \
  --initramfs output/buildroot/build/images/rootfs.cpio.gz \
  --firmware uefi --verify-state --output /srv/aegis-source-uefi-results
```

Repeat with `--firmware bios`; use the same explicit `--iso` with `bootloader-ab-check.py` for one-attempt recovery and slot-confirmation checks. The JSON results identify the ISO SHA-256, firmware and validation harness. These tests boot disposable files only and never install to the build machine's disks.

The early boot path applies the shipped kernel hardening settings. The service transaction reapplies them after forwarding changes, because Linux changes redirect behavior when forwarding is toggled. IPv4 send/accept redirects and IPv6 accept redirects are disabled for each existing interface as well as the all/default settings. Kernel pointer disclosure is restricted and unprivileged kernel-log reads are disabled. These are specific controls whose live values are checked in the guest; they do not establish a complete kernel-security qualification.

## Inline sensor and bounded logs

For the defense image, use **Defense → Detection rules** to stage, validate and activate a reviewed Suricata ruleset. The managed workflow writes the private installed file at `/var/lib/aegis/controller/sensor/local.rules`. **Firewall → Packet inspection** configures enabled state, routed interfaces, NFQUEUE number and fail-open/fail-closed behavior through a service-policy transaction. Reconnect and use **Confirm connectivity** within its 120-second window. Startup validates the selected rules with the local Suricata engine and binds the policy's queue number. Both traffic directions are queued according to the policy compiler. The supervisor reads real alerts from `/var/log/suricata/eve.json`. The detailed rule lifecycle is in [DETECTION.md](DETECTION.md). Passive IDS capture from a mirror/SPAN port requires a separately configured capture service; there is no passive-IDS topology selector in this milestone.

The deployed sensor configuration emits alerts and aggregate EVE statistics at a ten-second interval. Each sensor process has an 8 MiB per-file limit. On reaching it the process stops; its supervisor keeps one previous EVE file and restarts the sensor. This bounds the current-plus-previous EVE files to roughly 16 MiB. Statistics freshness, missing counters, loss observations and resets appear in management status; see [SENSOR-HEALTH.md](SENSOR-HEALTH.md). Controller stdout/stderr uses a separate private FIFO reader that retains a 1 MiB prefix and then drains/discards further output, keeping one previous file. The controller itself has no process-wide file-size limit; its durable state and audit bounds are independent. A sensor restart creates a brief listener gap: the default IPS policy fails closed, while an explicitly selected queue-bypass policy passes traffic during a listener gap. This simple engineering log strategy requires qualification for sustained alert volume; it is not a claim of lossless event retention or uninterrupted inspection.

The controller bounds EVE ingestion and reports backlog/dropped-record health. High traffic or alert saturation can exceed that budget, so this implementation does not promise a universal real-time response deadline. The real packet verdict path stays in nftables/Suricata; model latency does not determine per-packet forwarding.

## Kernel validation path

The ISO's normal entry performs unattended startup. The engineering image also has an `aegis.selftest=1` boot path for real nftables/DNS/DHCP/Suricata worker tests inside isolated guest network namespaces. Source-image qualification supplies a separate read-only diagnostic helper for fixture-only HTTP/mock services and file metadata observations: the source product's BusyBox omits the `httpd`, `nc` and `stat` applets. The harness exercises the actual product kernel, controller, nftables, DNS/DHCP service and sensor; the helper provides test transport and observations. Harmless marker signatures under `/tests` are test fixtures, not a production threat-rule feed. No validation script changes the host network. Exact package/source/license provenance is in [VALIDATION-IMAGE-SOURCES.md](VALIDATION-IMAGE-SOURCES.md). Current artifact results and limits are in [VALIDATION-0.5.md](VALIDATION-0.5.md); [VALIDATION.md](VALIDATION.md) retains the historical 0.3 measurements.

After a completed source build, collect its accompanying notices and source archives with `python3 scripts/collect-source-notices.py /path/to/buildroot-output/build`. This wrapper prevents recursive collection of the live build tree and preserves the upstream collection warnings. Those materials accompany the source ISO; they are not embedded in its initramfs. The provenance document explains the collected materials, the pinned Buildroot source supplement and the limits of the collection.

## Primary upstream references

- Buildroot release and manual: https://buildroot.org/download.html and https://buildroot.org/downloads/manual/manual.html
- Kernel source checksums: https://cdn.kernel.org/pub/linux/kernel/v6.x/sha256sums.asc
- GRUB environment blocks and firmware boot: https://www.gnu.org/software/grub/manual/grub/grub.html
- nftables atomic replacement: https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement
- Suricata inline modes: https://docs.suricata.io/en/suricata-8.0.8/ips/setting-up-ipsinline-for-linux.html
- dnsmasq documentation: https://thekelleys.org.uk/dnsmasq/doc.html

## Bootstrap TLS certificate profile in 0.3

Fresh automatic management certificates explicitly use a non-CA end-entity
profile (`CA:FALSE`), TLS server authentication EKU, digital-signature and RSA
key-encipherment usage, and the existing hostname/IP SAN list. Certificate
generation ignores distribution-specific request profiles; a vendor `v3_ca`
default can no longer turn the management certificate into a CA certificate.

Automatically owned certificates from an older CA profile are renewed at
service startup while retaining their existing private key. Their certificate
fingerprint changes; inspect the new fingerprint at the authenticated local
console when establishing trust. Matching non-CA bootstrap certificates are
preserved on ordinary restart. Operator-managed certificates without the
bootstrap ownership marker keep the existing preservation policy. These remain
self-signed bootstrap certificates, not certificates from a public CA.
