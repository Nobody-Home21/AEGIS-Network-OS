# Supplemental reconciliation of the supplied RouterOS installer image

## Corrected scope of the supplied references

The supplied `install-image-7.24.img` contains **15 distinct NPK packages**, not only installer boot files. Its `/11.npk` is byte-for-byte identical to both separately uploaded system NPKs. The image therefore contributes **14 additional package containers** to the supplied reference set. This supplements the earlier system-only audit; the original inventory and its qualification limits remain preserved. No Aegis source feature changed during this reconciliation. [Evidence: `validation/m06-continuation16/routeros-reference-reconciliation/RESULTS.json`, `CONTENT-COMPARISON.json`.]

The two external files are each 20,709,974 bytes with SHA-256 `f9547619cf5351e130061833a023ff3f18950522ed4d18a7fc8f06b07acf1df2`. The 134,217,728-byte image has SHA-256 `7f8fee513d4572e11ee8427d517e01ee81272c7daadf7bfd62a50648e4f5abaa`. All three inputs were rechecked unchanged after inspection. The image is a FAT32 volume starting at byte zero, labelled `Install`, with SYSLINUX OEM identification, 512-byte sectors, 262,144 total sectors, two equal FAT copies and no hidden-sector offset. The bytes in the legacy partition-table area belong to the volume boot record and were not treated as a partitioned disk. [Evidence: `RESULTS.json`, `IMAGE-INVENTORY.json`.]

The complete live FAT directory inventory has 23 regular files and two directories. Fifteen files are NPKs; the other eight are `/ldlinux.sys`, `/linux`, `/ldlinux.c32`, `/syslinux.cfg`, `/CHOOSE`, `/autorun.scr`, `/EFI/BOOT/refind.conf` and `/EFI/BOOT/BOOTX64.EFI`. The two small boot configurations name `/linux` and installer command-line options. `/CHOOSE` and `/autorun.scr` are empty. The image’s `/linux` bytes exactly match the system package’s `/boot/EFI/BOOT/BOOTX64.EFI`, both in its SquashFS and its compressed boot record. This is content identity, not a successful boot or installation claim. [Evidence: `IMAGE-INVENTORY.json`, `CONTENT-COMPARISON.json`.]

## Complete package inventory

Every NPK carries the internal architecture label `i386`, channel label `stable` and raw four-byte version field `00661807`. The human-readable `7.24` version is the supplied media/filename label; this review preserves the raw internal encoding rather than assigning an unverified decoder to it. Architecture labels also do not describe every contained object: observed ELF headers include 171 32-bit x86 objects and 483 64-bit x86 objects across the packages. Package labels, opaque container records and file hashes do not authenticate vendor origin or establish a supported release. [Evidence: all `package-*.json` files and `PROGRAM-INVENTORY.json`.]

The counts below include each package root and count overlapping paths once per package. They are a sum of package inventories, not a merged installed filesystem. “Program metadata” selects executable-mode regular files, all ELF-header regular files and non-directory `bin`/`sbin` paths; it includes libraries, kernel modules and symlinks and is not a feature count.

| Image path / package | NPK bytes | Filesystem entries: directories / files / links | Program metadata entries |
|---|---:|---|---:|
| `/1.npk` — `calea` | 24,721 | 7: 5 / 2 / 0 | 2 |
| `/2.npk` — `container` | 1,163,409 | 280: 42 / 237 / 1 | 235 |
| `/3.npk` — `dude` | 1,409,169 | 157: 12 / 144 / 1 | 4 |
| `/4.npk` — `gps` | 24,721 | 13: 8 / 4 / 1 | 3 |
| `/5.npk` — `iot` | 589,969 | 23: 9 / 13 / 1 | 12 |
| `/6.npk` — `netinstall` | 77,969 | 13: 8 / 4 / 1 | 3 |
| `/7.npk` — `openflow` | 82,065 | 19: 12 / 6 / 1 | 4 |
| `/8.npk` — `option` | 2,007,185 | 419: 5 / 4 / 410 | 411 |
| `/9.npk` — `python3` | 16,994,449 | 2,529: 202 / 2,319 / 8 | 58 |
| `/10.npk` — `rose-storage` | 5,251,217 | 117: 38 / 75 / 4 | 76 |
| `/11.npk` — `system` | 20,709,974 | 893: 276 / 582 / 35 | 540 |
| `/12.npk` — `tr069-client` | 159,889 | 15: 8 / 6 / 1 | 5 |
| `/13.npk` — `ups` | 37,009 | 14: 8 / 5 / 1 | 4 |
| `/14.npk` — `user-manager` | 413,841 | 44: 20 / 23 / 1 | 4 |
| `/15.npk` — `wireless` | 1,151,121 | 45: 19 / 25 / 1 | 20 |

Across all 15 packages, the inventory contains **4,588 filesystem entries: 672 directories, 3,449 regular files and 467 symlinks**. Every regular file was content-hashed, covering 136,688,608 decoded bytes. The complete program metadata index has 1,381 entries. The additional 14 packages contribute 3,695 filesystem entries beyond the 893 system-package entries. Every package’s complete section hashes, file names, types, modes, sizes, regular-file hashes, symlink targets and observed ELF headers are retained in its JSON inventory. Symlink targets were recorded as data and never followed on the host. [Evidence: `PACKAGE-SUMMARY.json`, `PROGRAM-INVENTORY.json`, all `package-*.json` files.]

The historical system inventory was reproduced byte-for-byte: SHA-256 `fff40bc3ab647056d66644d2981496cb26ee5126066b3fd93481dde2a9a6014e`. Its 893 filesystem metadata records and all 11 previously selected file hashes agree with this broader scan. An independent native SquashFS reader reproduced the hash and length of the smallest nonempty and largest regular file in each package, **30 comparisons**, including the 24,457,000-byte Python interpreter. These are static decoder cross-checks, not vendor execution or native feature tests. [Evidence: `VERIFICATION.json`.]

Package containers are distinct even when some payload files overlap. All five regular files in the standalone `ups` package match the corresponding `/bndl/ups` files in `system`. Other nontrivial shared payloads include the `exportfs.ko` module in `container` and `rose-storage`, and the filesystem checker in `rose-storage` and `system`. No install selection, package mount order or file-override behavior was inferred from these matches. [Evidence: `CONTENT-COMPARISON.json`.]

## Additional package coverage and remaining Aegis gaps

The following comparison covers all 14 newly identified package containers. It distinguishes observed supplied paths from the managed features exposed by Aegis. The source review covers the closed `Policy`, `AdvancedConfig` and `NetworkConfig` structures, the API route registry, operational compilers and appliance build profile. `SOURCE-SCOPE.json` binds 49 reviewed source/configuration files and records supporting searches. A missing keyword alone is not treated as proof. No package-specific runtime parity is established by this comparison. [Evidence: `COVERAGE.json`, `SOURCE-SCOPE.json`.]

### Additional package 1: calea — CALEA-labelled interception package

**Supplied contents.** `/nova/bin/calea` and a numeric console metadata file are present. The embedded package description identifies an electronic-surveillance role; this is a label observation. The binary and metadata were not used to derive an operational interception specification. [Evidence: `package-calea.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** The granular firewall has bounded logging, NFLOG and trace fields. Remote audit export handles the controller audit stream. There is no managed CALEA service, interception target or collector lifecycle, delivery protocol, or compliance qualification. Firewall logging and audit export do not establish that product feature. [Source: `src/granular_firewall.rs::Logging/Nflog/Tracing`, `src/advanced.rs::RemoteLogging`, `src/advanced.rs::compile`.]

### Additional package 2: container — Container and app management

**Supplied contents.** `/nova/bin/apps`, `/nova/bin/container`, associated metadata and kernel modules are present. Module paths include overlayfs, Ceph, netfilter and device drivers. These paths establish packaged objects; they do not show which workloads, privileges, devices or architectures the installer enables. [Evidence: `package-container.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** Aegis isolates its inference worker with a fixed process boundary and bounded typed requests. The product exposes no general container image registry, import, deployment, volume, network or workload lifecycle. The inference worker is an internal security boundary, not a container hosting API. [Source: `src/worker.rs::WorkerRequest`, `src/worker.rs`, `src/advanced.rs::AdvancedConfig`, `src/server.rs::router`.]

### Additional package 3: dude — Network monitoring and management

**Supplied contents.** `/nova/bin/dudes` plus web and supporting assets are present. Their exact polling, discovery, mapping, agent and licensing behavior remains unqualified. [Evidence: `package-dude.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** `Monitor::snapshot` reports this appliance’s CPU, memory, disks, interface counters and bounded traffic history. There is no managed multi-device monitoring server, remote-device inventory, SNMP poller, topology-map editor or Dude interoperability layer. Local appliance observability is the bounded implemented scope. [Source: `src/dashboard.rs::Monitor::snapshot`, `src/server.rs::dashboard_get`, `src/server.rs::router`.]

### Additional package 4: gps — GPS and reference clocks

**Supplied contents.** `/nova/bin/gps` plus web/console metadata are present under the GPS package label. No device or satellite receiver was exercised. [Evidence: `package-gps.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** Time configuration selects network NTP/NTS servers, public trust material and optional scoped NTP serving. No GPS receiver, serial input, PPS source or chrony reference-clock configuration is exposed. A network time service is not evidence of managed GPS hardware support. [Source: `src/advanced.rs::TimeConfig`, `src/advanced.rs::TimeServer`, `src/advanced.rs::compile`.]

### Additional package 5: iot — IoT-related programs and protocols

**Supplied contents.** Program paths are `/nova/bin/bluetooth`, `lora`, `lora-updater`, `lora-worker`, `modbus`, `mqtt` and `wiliot`. The full paths, hashes and ELF headers are retained. In particular, `wiliot` and helper names remain opaque roles without a reviewed runtime specification. [Evidence: `package-iot.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** Aegis provides typed IP interfaces, firewall policy and the separately enumerated advanced network services. There are no managed Bluetooth, LoRa, MQTT, Modbus or Wiliot service/device configurations, brokers, gateways, provisioning flows or native interoperability cases. Generic IP transport and port rules do not implement these endpoints. [Source: `src/network.rs::NetworkInterface`, `src/policy.rs::Policy`, `src/advanced.rs::AdvancedConfig`, `src/server.rs::router`.]

### Additional package 6: netinstall — Network installer package

**Supplied contents.** `/nova/bin/netinstall` is present. The description label refers to installation between RouterBOARD devices; no wire protocol, device model or recovery behavior was verified. [Evidence: `package-netinstall.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** The Aegis installation script handles selected local BIOS/UEFI media and eligible disks, with existing-state preservation and explicit boot identity checks. There is no RouterBOARD Netinstall protocol, network installer service or remote vendor-device recovery implementation. Aegis’s own local installation path has a separate native qualification boundary. [Source: `appliance/validation/install.sh`, `appliance/buildroot/board/x86_64/post-build.sh`, `src/appliance_status.rs`.]

### Additional package 7: openflow — OpenFlow-labelled package

**Supplied contents.** `/nova/bin/ofclient` and `/lib/modules/5.6.3-64/misc/openflow.ko` are present. The package name and paths do not establish protocol versions, controller compatibility or working datapath behavior. [Evidence: `package-openflow.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** Aegis generates its own deterministic nftables policy and manages typed Linux topology. No OpenFlow controller endpoint, switch agent, flow-table API, controller discovery or protocol interoperability is exposed. [Source: `src/granular_firewall.rs`, `src/policy.rs::compile_nft`, `src/network.rs::NetworkConfig`, `src/server.rs::router`.]

### Additional package 8: option — Shell/toolbox package and opaque helper

**Supplied contents.** The filesystem contains `/bin/busybox`, 410 symlinks across the package, `/bin/keygen` and two regular web metadata/assets. `busybox` has a 32-bit x86 ELF header; `keygen` has a 64-bit x86 ELF header. The name `keygen` is retained as an opaque program identity; no purpose, entitlement, licensing behavior or provenance is inferred from that name. [Evidence: `package-option.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** The Aegis build profile configures its own BusyBox-based system and an ARPING fragment for interface transitions. No equality of applet selection, shell behavior, vendor tooling or the opaque helper is established. A common component name is infrastructure overlap rather than RouterOS package compatibility; none of these supplied binaries was imported. [Source: `appliance/buildroot/configs/aegis_x86_64_defconfig`, `appliance/buildroot/board/x86_64/busybox.fragment`, `appliance/buildroot/board/x86_64/post-build.sh`.]

### Additional package 9: python3 — Python interpreter and library environment

**Supplied contents.** The package label describes Python 3.11.13. The inventory contains `/bin/python3.11` (24,457,000 bytes), interpreter aliases, pip/2to3/idle/pydoc helpers and library/test files. The interpreter’s bytes were hashed as bounded blocks and independently compared through unsquashfs; it was never run or imported. [Evidence: `package-python3.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** Python is used by host-side build, image and validation helpers. The reviewed Buildroot profile and product API do not expose a managed Python application environment, package installation, script scheduling or general customer-code execution. Host build tools do not establish a target appliance scripting feature. [Source: `appliance/buildroot/board/x86_64/post-build.sh`, `appliance/buildroot/board/x86_64/post-image.sh`, `appliance/buildroot/configs/aegis_x86_64_defconfig`, `src/server.rs::router`.]

### Additional package 10: rose-storage — Storage and network storage

**Supplied contents.** The package includes `btrfs`, `e2fsck`, `fio`, `mdadm`, `mkfs.xfs`, `nvme`, `rsync`, `sedutil-cli`, `smartctl`, `switchtec`, XFS tools and `/nova/bin/filesync`. Module paths cover RAID/device mapper, NVMe fabrics/TCP, iSCSI, NFS and related filesystems. The embedded description also names SMB. That label does not establish an active or interoperable SMB implementation. [Evidence: `package-rose-storage.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** Aegis observes local disk state and manages its own installation/state volumes. Its administrator SSH endpoint offers bounded internal SFTP. There is no managed RAID/storage-pool configuration, network block target, NVMe/TCP or iSCSI session lifecycle, NFS/SMB share service, or rsync/filesync administration. Recognizing an NVMe device name and installing to local storage does not establish network storage support. The installer explicitly excludes RAID/device-mapper candidates from automatic whole-disk selection. [Source: `src/appliance_status.rs::disk_name/disk_inventory`, `appliance/validation/install.sh`, `src/ssh.rs::compile`, `src/advanced.rs::AdvancedConfig`.]

### Additional package 11: tr069-client — TR-069/CWMP remote provisioning

**Supplied contents.** `/nova/bin/tr069-client`, `/nova/bin/reset-cwmp` and `/nova/bin/httpbtest` are present. The package description identifies an agent/client. Neither ACS compatibility nor a supported management data model was tested. [Evidence: `package-tr069-client.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** Aegis has its own authenticated HTTPS management API and optional scoped SSH administration. No TR-069/CWMP client, ACS enrolment or periodic inform configuration, remote data-model mapping or provisioning lifecycle exists in the reviewed controls. [Source: `src/server.rs::router`, `src/auth.rs::AuthService`, `src/ssh.rs::SshConfig`, `src/advanced.rs::AdvancedConfig`.]

### Additional package 12: ups — UPS monitoring and control

**Supplied contents.** `/nova/bin/ups` and `/nova/bin/ups-waker` occur alongside UI/console assets. All five regular files exactly match files under the system package’s `/bndl/ups` prefix after removing that prefix. The standalone NPK is still a distinct container with its own metadata. [Evidence: `package-ups.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** Aegis preserves installation and configuration state through its normal lifecycle. No managed UPS device, APC protocol, power telemetry, shutdown threshold or UPS-triggered shutdown service is exposed. State preservation is not UPS hardware control. [Source: `src/advanced.rs::AdvancedConfig`, `src/services.rs`, `src/server.rs::router`, `appliance/buildroot/configs/aegis_x86_64_defconfig`.]

### Additional package 13: user-manager — User management, accounting and portal assets

**Supplied contents.** `/nova/bin/manager`, user-manager web endpoints/assets, report templates and voucher export/print templates are present. Payment-related image names and certificate files are static assets; no payment, billing, AAA or operational entitlement is inferred from their presence. [Evidence: `package-user-manager.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** The local authentication service has a single `admin` identity sharing the appliance console password boundary; managed SSH permits the configured administrator authentication methods. There is no multi-user tenant/account management, RADIUS server, subscriber accounting, voucher issuance or billing portal. The administrator login service does not provide that broader package role. [Source: `src/auth.rs::AuthService/status/login`, `src/ssh.rs::compile`, `src/server.rs::router`.]

### Additional package 14: wireless — Wireless interface and controller scope

**Supplied contents.** `/nova/bin/wireless`, radio driver modules and `capsman.ko`, `capsmanglue.ko`, `wlan.ko` paths are present. This is additional supplied content beyond the system package’s separate `/bndl/wifi` tree. No PHY, radio mode, channel, security option or controller protocol was exercised. [Evidence: `package-wireless.json` and `PROGRAM-INVENTORY.json`.]

**Aegis source scope and gap.** The network schema validates Ethernet, VLAN and bridge kinds; advanced controls cover the specifically enumerated IP services and links. There is no managed Wi-Fi AP/client, SSID, radio/channel/regulatory configuration or CAPsMAN-compatible controller. Driver and module presence cannot establish hardware support or vendor feature parity. [Source: `src/network.rs::NetworkInterface`, `src/network.rs::NetworkConfig::validate`, `src/advanced.rs::AdvancedConfig`, `appliance/buildroot/configs/aegis_x86_64_defconfig`.]

## Interpretation and preserved evidence boundary

This reconciliation corrects the reference-set scope. It does not turn an opaque binary name, a module, an embedded description or a static string into a demonstrated protocol implementation. In particular, unknown helpers, numeric console metadata, package UI assets, the `option` package’s `keygen`, and vendor-specific names retain an unknown operational role unless separately documented and qualified. A supplied package can contain a feature-related object without that feature being enabled, licensed, supported on the target hardware or interoperable in a tested configuration.

The complete inventory is limited to live FAT directory entries and the exact NPK structures parsed from them. Deleted entries, unallocated sectors, arbitrary nested formats and every proprietary behavioral option are outside this scan. No vendor program was executed or imported, no vendor filesystem was mounted, no decoded vendor executable was saved, and no vendor signature was authenticated. The independent verification used only trusted local mtools and SquashFS readers. Retained outputs contain metadata, hashes, ELF-header fields and the two tiny boot configuration texts; they do not contain copied vendor executables. Compressed package bytes were passed to the independent reader through anonymous memory and did not become additional persisted vendor artifacts.

Aegis’s current source, engineering image, native runtime tests and installed persistence remain separately qualified objects. The extra package findings expand the comparison and expose additional missing managed features; they do not create implementation or release-parity claims. The original system-only evidence and the original 25 report tables remain intact. When this section is appended to the canonical audit, its package table follows those 25 tables. Final PDF widths and pagination must be checked for the appended table.

## Supplemental evidence index and reproduction

The authoritative receipts are `RESULTS.json` for reference identity and scan counts; `IMAGE-INVENTORY.json` and `fat-directory.txt` for the live FAT volume; `PACKAGE-SUMMARY.json` and 15 `package-*.json` files for package content; `PROGRAM-INVENTORY.json` for the complete structural program index; `CONTENT-COMPARISON.json` for duplicates and overlaps; `VERIFICATION.json` for independent static decoding checks; and `COVERAGE.json` plus `SOURCE-SCOPE.json` for current Aegis source mapping. All are under `docs/validation/m06-continuation16/routeros-reference-reconciliation/`.

`reconcile-reference.py` and `verify-reference.py` reproduce the metadata with explicit `--repo`, `--reference-dir`, `--tools-root` and `--output-dir` arguments. Use a new output directory: both scripts refuse to overwrite their completed result receipt. Set `PYTHONDONTWRITEBYTECODE=1`; the scripts also suppress Python bytecode generation internally. The original trusted `scripts/inspect-npk.py` is hash-pinned and remains unchanged.
