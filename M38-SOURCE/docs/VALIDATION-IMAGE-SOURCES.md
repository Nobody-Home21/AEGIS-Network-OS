# Validation image provenance and source acquisition

This delivery contains two separately identified BIOS/UEFI images. The engineering image uses **Debian trixie amd64 binaries** and the AEGIS controller. The 0.3 Buildroot-base image retains the verified kernel and userland from the 0.2 source build, with an audited incremental replacement of the controller and seven integration entries. **It is not a fresh full Buildroot rebuild.** Both use unattended blank-disk installation. Their manifests and exact-artifact test reports are separate; neither is described as a production-qualified release.

## Current 0.3 delivery and source relationship

Both current images contain the same 5,713,968-byte AEGIS 0.3.0 controller, compiled with Rust 1.100.0, SHA-256 `35a7dffdd63b57c1d3a199a5ce7a14ef84fe9593b219311ac625389814b39d37`. The current engineering ISO is 78,745,600 bytes (`d3935ac0292613a2ff64b691ef698950af290c3343e46e41a9e3464f55d2229b`); the Buildroot-base ISO is 84,541,440 bytes (`8d1830709992f22d2a36cc1ce454034e46ba84a1ccf0d3411fb026b8934b2f4c`). [Current artifact identities](validation/m03-artifacts.json) and [validation results](VALIDATION.md) supersede the historical image sizes and controller versions below.

`appliance/validation/upgrade-source-base.py` applies the incremental update to the verified source-base initramfs. Its [audit](validation/m03-source-incremental-build.json) records 2,561 newc entries including the trailer, with exactly eight replaced entries: the controller, release identity, public engineering trust, sensor YAML, startup service, sensor supervisor, worker self-test and image-kind label. Every other complete record, including its data and metadata, is preserved byte for byte. The Linux 6.12.117 kernel, Suricata 8.0.7, libraries and bootloaders are unchanged. The normal Buildroot recipes and overlay have also been updated, but a fresh full build using those recipes was not run for 0.3.

The existing three-part upstream/build-source collection remains the source material for those unchanged base components. It also contains the unchanged third-party controller dependencies; the **0.3 project ZIP supplies the new AEGIS controller and integration source**, so retain it alongside that collection. The 0.3 compact notice archive preserves the old Buildroot notice contents under `unchanged-source-base-0.2/` and supplies the current controller notice inventory. All 202 locked third-party Cargo archives and 380 notice/declaration files were reverified. The [notice audit](validation/m03-controller-notice-audit.json) and [bundle record](validation/m03-notice-bundle.json) describe the exact coverage. This combination is not presented as a completed redistribution/license review.

The new public validation signer is `aegis-engineering-validation-0-3`; its private key is excluded. The former 0.2 private test signer was not retained, so no signed 0.2-to-0.3 update under the previous trust key is supplied. See [UPDATES.md](UPDATES.md) for operator-controlled signing and trust requirements.

## Exact inputs

`appliance/validation/debian-packages.json` records every downloaded `.deb` input used for the guest and its local build/boot tooling: binary package/version/architecture, archive URL, SHA-256, corresponding Debian source package/version and `.dsc` URL, and copyright file location. The list intentionally includes tools such as QEMU, xorriso and build prerequisites that are **not** installed in the guest. The generated `BUILD-MANIFEST.json` records the actual copied guest files, source paths and SHA-256 values, plus hashes of the final filesystem's regular files. The controller's staged ELF checksum is included there. The current copy is [m03-engineering-image-file-manifest.json](validation/m03-engineering-image-file-manifest.json). `docs/validation/image-file-manifest.json` is the retained 0.2 engineering manifest; it must not be mistaken for the current 0.3 image identity.

Core guest components include Linux 6.12.117+deb13-amd64, BusyBox 1.37.0, nftables 1.1.3, dnsmasq 2.91 and Suricata 7.0.10. Package revisions and every linked library are specified in the JSON lock; security backport revisions matter and must be retained. The source Buildroot defense profile uses Buildroot's own independently pinned Suricata version instead.

Utilities, shared libraries, dynamic loader, protocol/service databases, public CA certificates and OpenSSL configuration are taken from the pinned extracted packages. No host-installed utility binaries or unknown host library closure are copied into the final validation image. The CA bundle is assembled from those packages' public PEM roots. No private model credentials, generated administrator tokens, TLS server private keys or test TLS private keys are baked in. The deliberately public factory login is admin/aegis and is initialized on fresh state. Installation utilities (GRUB, partition/filesystem tools and GNU cmp) come from the same pinned package lock.

## Notices and licenses

The Debian engineering guest preserves package copyright notices at `/usr/share/doc/<package>/copyright` and referenced texts at `/usr/share/common-licenses`. The original controller license is `/usr/share/doc/aegis/LICENSE` (Apache-2.0). Each third-party component retains its own license; the controller's license does not relicense them. The package lock is also included at `/usr/share/doc/aegis/validation-debian-packages.json`.

This source manifest and acquisition recipe support reproducibility and review; they are not a claim that a public binary release has completed its redistribution/license review. Preserve notices and obtain the complete corresponding sources and required build materials before redistributing a release. Debian source packages include Debian patches and packaging, which matter when matching Debian binaries.

## Reconstruct the binary test environment

On a Linux build machine with Python 3, curl and `dpkg-deb`, from the repository root:

```bash
python3 appliance/validation/fetch-deps.py --output /srv/aegis-validation-tools
cargo build --locked --release
python3 appliance/validation/build-initramfs.py \
  --deb-root /srv/aegis-validation-tools/debian-root \
  --binary target/release/aegis --suricata \
  --output /srv/aegis-validation-image
appliance/validation/build-iso.sh \
  /srv/aegis-validation-tools/debian-root /srv/aegis-validation-image
python3 appliance/validation/automatic-network-check.py \
  --tool-root /srv/aegis-validation-tools/debian-root \
  --image-dir /srv/aegis-validation-image --scenario two-dhcp --mutations \
  --output-dir /srv/aegis-network-check
python3 appliance/validation/installer-boot-check.py \
  --tool-root /srv/aegis-validation-tools/debian-root \
  --image-dir /srv/aegis-validation-image --output /srv/aegis-install-check \
  --verify-state
rustc --edition 2021 -C opt-level=s -C strip=symbols \
  appliance/validation/control-probe.rs -o /srv/aegis-control-probe
python3 appliance/validation/boot-check.py \
  --tool-root /srv/aegis-validation-tools/debian-root \
  --image-dir /srv/aegis-validation-image --mode selftest \
  --control-probe /srv/aegis-control-probe
```

The downloader verifies each `.deb` against its pinned SHA-256 and extracts only into the requested directory. It does not invoke package installation, post-install scripts, host network changes or privileged mounting. HTTPS transport and pinned archive hashes are checked; this utility does not assert that it verifies the Debian archive's OpenPGP signing chain. QEMU tests use software emulation and network namespaces inside the guest.

The boot checkers use host `tesseract` and Python `Pillow` to inspect the actual VGA framebuffer. Product VM boots disable serial and receive no boot-menu input. The network matrix exercises one/two/three NICs, actual DHCP leases, no-DHCP fallback, ingress isolation, rename/MTU, confirmation/rollback and injected supervisor failures. A separate `delayed-dhcp-check.py` gate starts a private WAN DHCP server after LAN-only startup, keeping the WAN link up throughout. The installation harness uses disposable disk files and checks disk-only cold boot, password/network persistence, data preservation and ambiguous-target behavior. It never formats a host block device.

The console `selftest` mode authenticates through the actual VGA keyboard/login path and combines startup, password, retained-state and packet/DNS/DHCP/sensor/worker checks. Screenshots and credentials are private temporary intermediates, removed after the run. Temporary diagnostic endpoints exist only inside disposable test guests after explicit test setup; they are not shipping services. Output hashes tie each successful test to the exact image that ran.

## Obtain corresponding Debian sources

To fetch the `.dsc` descriptors and all source archives listed in their SHA-256 sections:

```bash
python3 appliance/validation/fetch-deps.py \
  --output /srv/aegis-validation-tools --sources
```

This can require several GiB. Source archives are checked against the downloaded descriptor's SHA-256 section. For signature-authenticated source acquisition, use Debian's archive keyring and normal APT source workflow for the exact `source_package` and `source_version` in the lock, or verify each descriptor with `dscverify` before extraction. If a package version has moved out of the current mirror pool, retrieve that same version from `https://snapshot.debian.org/`; retain the pinned binary hash and do not silently substitute a newer package.

## Historical 0.2 full Buildroot build

The retained 0.2 full source build used Buildroot **2026.08.2**, including its cross-toolchain, Linux kernel, target libraries and utilities, Suricata, and AEGIS. The selected package inventory is in `docs/validation/source-buildroot-packages.json`; the resolved Buildroot and Linux configurations, kernel configuration check and image manifest are recorded separately beside it. The actual kernel configuration passed 113 required profile checks. This checks compiled selections, not just the requested configuration fragment.

Selected actual source-image versions are:

| Component | Version |
| --- | --- |
| Linux | 6.12.117 |
| Suricata | 8.0.7 |
| nftables | 1.1.4 |
| dnsmasq | 2.93 |
| BusyBox | 1.38.0 |
| iproute2 | 7.1.0 |
| OpenSSL | 3.6.5 |
| GRUB | 2.14 |
| util-linux | 2.41.5 |
| GCC | 15.3.0 |
| Rust used for the source controller | 1.97.1 |

The source controller is 5,408,496 bytes. Its different checksum from the engineering controller reflects its separate toolchain build; the 20 controller source/web inputs were checked against the frozen source inventory. Suricata's native CPU tuning was explicitly disabled before a clean rebuild. Actual ELF/build-info observations are in `source-userland-build-info.json` and `source-suricata-build-info.txt`; runtime sensor behavior still requires the source image's own guest tests.

An actual logout test found that BusyBox history saving could replace `/dev/null` when the shared profile set `HISTFILE=/dev/null`. The corrected profile sets an empty history path. Both frozen initramfs images received a reviewed **profile-only** correction: `appliance/validation/repack-profile.py` preserves every other newc entry byte for byte and records the exact content change. The source audit is `docs/validation/source-profile-correction.json`; the engineering audit is `engineering-profile-correction.json`.

The source native gate then found that Suricata's public `classification.config`, `reference.config` and implicit `threshold.config` had inherited mode 0600. The isolated validator could not read them. A separate source-only metadata correction sets those three root-owned files to 0644 and preserves all archive content bytes. `source-sensor-metadata-correction.json` records the exact scope. The normal post-build script now enforces those modes with regular-file and directory/symlink checks. Kernels, controllers, library contents and privilege limits did not change. Pre-correction tests retain their original hashes; corrected-image native/logout and update/restore gates have separate reports.

The corrected source ISO is 84,133,888 bytes, SHA-256 `425a5f8e8b42f3050c58ebff1e6f4a914343164ffa87ecf350867c9561206b58`. Its initramfs is 47,523,336 bytes, SHA-256 `1bcbdfdb45a8c4d3beea1ea24206853e13c6b85d31df945071f1b4f4ce5b798e`. The source kernel remains SHA-256 `5cf5378434bea86a57155d34800aa7641997c70a6677e533902c01f46eba527c`. The earlier auxiliary SquashFS predates these corrections and is excluded from the corrected runtime distribution; the appliance boots and installs the initramfs. A fresh normal Buildroot build consumes the corrected overlay and post-build rules for both filesystem formats.

## Source-image notices and collected upstream/build sources

The Buildroot notices and source materials **accompany the source ISO**. They are not embedded in its initramfs. The collection contains Buildroot's target/host manifests, target/host license texts, original README and warnings, source archives and applied patch lists. The separately supplied project source contains the external Buildroot recipes, overlay, installer and build scripts needed with those materials. The AEGIS archive is deliberately bounded to the actual built Cargo manifests, license, source, web assets and complete vendored dependency tree; it does not recursively copy the live project, build output or private validation state.

Use the wrapper after a completed source build:

```bash
python3 scripts/collect-source-notices.py /srv/aegis-build/build
python3 scripts/package-source-materials.py \
  --legal-info /srv/aegis-build/build/legal-info --output-dir /srv/aegis-release
```

For a separately reviewed image directory, supply `--images /srv/aegis-reviewed-images`. The wrapper verifies every image hash before and after collection, locks the output tree and points Buildroot's local-package collector at a bounded source snapshot. Calling `make legal-info` directly with this local package pointed at a project containing its own build output can recursively copy that output. Keep Buildroot's own `host/lib` ahead of unrelated host libraries when supplying `LD_LIBRARY_PATH` for its tools.

The collector preserves two observed warnings: Buildroot's generic collection did not save the Buildroot framework source, and the local AEGIS license had no package hash file. The wrapper adds the exact pinned `buildroot-2026.08.2.tar.xz` as an explicit supplement while preserving the original warning. The license text is retained and included in the generated file checksum inventory; the warning is not represented as a successful expected-hash comparison. `collection.json` records these warnings, the supplement's checksum and the unchanged image identities.

Completed compiler intermediates were pruned to fit the build workspace. The first collection attempt stopped because five completed packages had lost their patch-list metadata. Those lists were reconstructed only from the preserved build log and exact pinned patch files before the successful collection; no compiled source, binary or image was changed. `docs/validation/source-patch-metadata-restoration.json` records the evidence hashes and exact restored lists.

The compact notice bundle includes the package manifests and license texts. The larger, optional split archive contains the **collected upstream/build sources** and accompanying notices. Its filenames use `corresponding-sources`; that label does not assert that all redistribution obligations have been reviewed. Preserve all parts, verify their published checksums, concatenate them in numerical order, and extract the resulting gzip-compressed tar stream. The accompanying README gives exact commands and a checksum for the complete stream.

The corrected controller Rust notice inventory covers all **202** third-party entries in Cargo.lock, including build/development and other-platform dependencies. Its 380 notice/declaration files have explicit source hashes in `third-party/rust-licenses/PROVENANCE.json`. The two old GNU import-library crates omit license texts from their published archives; their own Cargo.toml declarations are retained, with four clearly labelled project-license supplements from the locked companion `winapi` 0.3.9. Those supplements are verified against the companion's source checksums, not misattributed to the GNU crates. `scripts/collect-controller-notices.py` regenerates this inventory from the exact completed controller vendor tree.

The corrected compact/core notice inventory supplements the already frozen collected upstream/build-source bundle. That bundle already contains the complete vendor sources and their original notices, so this inventory correction does not change the large source parts or either appliance image. The controller inventory does not stand in for Suricata's Rust dependencies or every other package's license material. Public upstream example/test keys may remain in unmodified vendored sources; the archive audit distinguishes these published fixtures from generated appliance or validation credentials. No completed redistribution/license review or blanket legal-compliance conclusion is claimed.
