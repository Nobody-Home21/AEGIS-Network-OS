# QA12 immutable derivation and update/restore qualification

This continuation prepares disposable public-trust fixtures from the exact, completely source-qualified engineering12 image. It preserves the production image and uses the unchanged frozen `derive-immutable-fixture.py`, `build-squashfs-root.py`, `build-iso.sh`, and `update-lifecycle-check.py` implementations.

At preparation time, no QA image has been built and no guest has run. Guest execution awaits the explicit image-ready and VM-resource message. Inert preparation controls are separate from native qualification.

## Protected inputs and exact changes

`prepare-qa12.py` requires explicit source-manifest, controller, and image-manifest identities. Its pinned existing guard requires a complete matching source PASS, the exact source archive and receipts, all engineering12 artifacts, the preserved native foundation, and no source-delta exemptions. Public QA inputs are pinned to these hashes:

| Public file | SHA-256 |
| --- | --- |
| `update-trust.json` | `8c2656da4f67141d8c880be08eb28ed439356abfd0436278296cca56399788fc` |
| `release-601.json` | `3cf48256d5f567a3ef997122e7be9f2fb7d16d48cdda35865f3ce49f07b04eb8` |
| `release-602.json` | `d60e9be04d92c934d43a3d149d2f3de21ed383f3ed8c16efc855151a93df53a2` |

The public directory is `/workspace/scratch/b970c68c70bb/runtime/qa12-public`. Its trust file contains one unrevoked signer named `aegis-engineering12-disposable-qa`. The existing minimum sequence of 200 remains unchanged; generation4 signed update manifests require minimum source sequence 600.

| Derivative | Protected release | Exact allowed changed root paths |
| --- | --- | --- |
| `base` | `0.6.0-engineering12`, sequence 600, schema 4 | `etc/aegis/update-trust.json` |
| `601` | `0.6.0-engineering12-lifecycle.601`, sequence 601, schema 4 | Public trust and `etc/aegis/release.json` |
| `602` | `0.6.0-engineering12-lifecycle.602`, sequence 602, schema 4 | Public trust and `etc/aegis/release.json` |

All three derive independently from the same production staging root. All 4,733 packaged records are compared, including ordinary-file hashes, modes, ownership, links, timestamps, symlink text, directory authority, and the two device records. No path may be added or removed. The controller, S40 launcher, boot and install code, native engines, dependencies, modules and kernel remain identical.

The wrapper reconstructs the full baseline newc archive and bootstrap and compares their exact identities with the qualified image. Before deriving candidates in execute mode, it also rebuilds the unchanged compressed root and bootstrap and requires byte-for-byte reproduction. Each candidate's full archive is independently reconstructed to verify the lower deriver's immutable-build input receipt. Actual candidate root extraction confirms the complete delta and exact public trust/release bytes.

The only bootstrap change is the existing `etc/aegis/rootfs.sha256` contents. Its metadata and every other record must remain unchanged. The base ISO is built through the frozen ISO script; independent readback verifies its complete 11-file contract, the three exact payloads and `SHA256SUMS`. All completed payloads and receipts are checked again before a composition can report PASS.

## Signing-key boundary

The derivation wrapper accepts **no signing-key argument**, opens no signing key, and copies only the three reviewed public JSON inputs to its evidence directory. It checks public schemas before construction. Public-trust fixtures remain explicitly labeled disposable QA artifacts.

The later lifecycle wrapper accepts the existing private key path `/workspace/scratch/b970c68c70bb/runtime/qa12-private/signing-key.json`. It checks ordinary-file authority, private directory/file permissions and ownership, then derives the public key in memory and requires an exact match with the pinned trust. It records only public signer metadata. Neither the seed nor the key file is copied into source, public inputs, images, packages, logs or evidence. The saved command replaces the private path with `<private-signing-key>`.

The unchanged lifecycle harness creates its own signed bundles. Keep the real production kernel in both candidate directories. For sequence 602, that harness creates a separate 54-byte deliberately invalid kernel inside its temporary directory, signs the negative fixture, and tests actual boot rollback. The retained `602/vmlinuz` is never corrupted.

## Commands

Source the recipes after selecting the completed source and matching production image. Sourcing only defines functions:

```bash
source /workspace/scratch/b970c68c70bb/aegis-checkpoint15/aegis-network-os/docs/validation/m06-continuation16/qa12-command-recipes.sh
```

Set `aegis_selected_source`, `aegis_selected_manifest`, `aegis_selected_controller` and `aegis_selected_image_manifest` from the final matching qualification and image receipts. No source qualification path or controller identity is embedded in these functions.

Derivation uses a fresh external output directory:

```bash
aegis_qa12_derive_recipe --check-only \
  "$aegis_selected_source" "$aegis_selected_manifest" \
  "$aegis_selected_controller" "$aegis_selected_image_manifest" \
  /workspace/scratch/b970c68c70bb/qa12-derived

aegis_qa12_derive_recipe --execute \
  "$aegis_selected_source" "$aegis_selected_manifest" \
  "$aegis_selected_controller" "$aegis_selected_image_manifest" \
  /workspace/scratch/b970c68c70bb/qa12-derived
```

`--check-only` creates temporary reproduction files but no candidate image or output directory. The execute path preserves every public receipt and command log under the new output. A completed derivation prints the SHA-256 of `QA12-COMPOSITION.json`.

The reviewed preparer identity is `29d9c3bd179a6c2a6ceaf0b29271679f9350f2cf967358fcf5b4eba1266991a1`. Select it as `aegis_selected_qa_builder`; select the completed composition hash as `aegis_selected_qa_composition`.

After explicit VM-budget authorization, run the firmware profiles sequentially. First perform the exact input check:

```bash
aegis_qa12_lifecycle_recipe bios --check-only \
  "$aegis_selected_source" "$aegis_selected_manifest" \
  "$aegis_selected_controller" "$aegis_selected_image_manifest" \
  /workspace/scratch/b970c68c70bb/qa12-derived \
  "$aegis_selected_qa_builder" "$aegis_selected_qa_composition" \
  /workspace/scratch/b970c68c70bb/qa12-lifecycle-bios
```

Then execute that exact profile:

```bash
aegis_qa12_lifecycle_recipe bios --execute \
  "$aegis_selected_source" "$aegis_selected_manifest" \
  "$aegis_selected_controller" "$aegis_selected_image_manifest" \
  /workspace/scratch/b970c68c70bb/qa12-derived \
  "$aegis_selected_qa_builder" "$aegis_selected_qa_composition" \
  /workspace/scratch/b970c68c70bb/qa12-lifecycle-bios
```

Use `uefi` and a distinct fresh `/workspace/scratch/b970c68c70bb/qa12-lifecycle-uefi` output for the UEFI check and execution. The wrapper starts one original harness at a time. It supplies 4,096 MiB RAM and retains the original harness's two TCG vCPUs; that harness has no `--vcpus` argument.

The runtime command always supplies `--rootfs`, `--valid-candidate-dir`, `--invalid-candidate-dir`, and `--verify-extension-restore`. It uses these recovered exact SSH roots:

```text
--ssh-client-root /workspace/scratch/b970c68c70bb/runtime/ssh-peers/engines-root
--ssh-library-root /workspace/scratch/b970c68c70bb/runtime/dnssec-peers/engines-root
```

The wrapper rechecks all 153 SSH extraction records, all 1,660 library records, and the actual 17-input loader resolution. Runtime executable, library and firmware inputs are bound before and after the guest. It also rechecks the complete source, production image, public inputs, QA composition, QA payloads and evidence inventory after a successful native run.

## Native scope and preserved results

The original lifecycle harness proves automatic installation, disk boot, encrypted restore with an actual controlled restart, signed candidate activation and independent confirmation, another disk-only cold boot, deliberately failed kernel rollback, anti-replay sequence retention, and LAN-only management. The extension profile provisions only synthetic Geo, CA, WireGuard, SSH and provider fixtures through supported authenticated APIs. It performs no external provider inference requests.

The provider observations restore a saved **stored** value and check it after restore, activation, cold boot and rollback. Native restoration of a removed marker remains outside this fixture. The separate installed credential supplement covers removal-marker cold persistence and stale-environment suppression. This QA restore fixture uses small synthetic Geo inputs; it is separate from the full current-country-database installed profile and does not claim reproduction of the missing historical CSV.

Each firmware run preserves `INPUT-BINDINGS.json`, `lifecycle.log`, the unchanged harness's original reports under `native/`, and `QA12-LIFECYCLE-RESULT.json`. A failure keeps those files and requires a new output path for any later attempt. No result is promoted from an inert preparation control to a native pass.
