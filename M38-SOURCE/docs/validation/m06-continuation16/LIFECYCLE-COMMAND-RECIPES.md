# Engineering12 continuation lifecycle commands

The functions in `lifecycle-command-recipes.sh` retain the original managed-core and installer assertions, add the reviewed managed-family/optical callbacks, and require explicit source, controller and image identities. Sourcing the file only defines functions. It does not start a guest.

Native execution is pending. The commands require a complete matching source PASS and a guarded engineering12 image derivation. An incomplete or replaced source qualification is refused; there are no source-delta exemptions.

## Current preparation record

The controller available when these recipes were prepared came from `/workspace/scratch/b970c68c70bb/qualification16`. Its complete source matrix was still pending. These identities are a preparation record, not an automatic execution selection:

| Input | SHA-256 |
| --- | --- |
| qualification16 frozen source manifest | `861219817bdc88cb2bee5e8f48b2f885c21cf58415a6b2f9d4ba4d7af54890b5` |
| qualification16 controller | `5b8d4b2f9fa260aaa5370ebd6ede296154dd7b206a0c2982068264a913cc6dd6` |
| lifecycle recipe file | `8db2e44a564fbae85f506ca1e79219d5933866015d4249b761c09826f70dc151` |

The recipe functions do not embed that source tuple. If the source changes during qualification, select the new completed qualification directory, its frozen manifest hash and its matching controller hash. Select the image manifest hash from the matching, reviewed engineering12 derivation. A source receipt and image derived from different inputs cannot be combined.

## Fixed paths and peer recovery

The default workspace is `/workspace/scratch/b970c68c70bb`; the image directory is `engineering12`, the tool root is `runtime/tools`, and the repository is `aegis-checkpoint15/aegis-network-os` beneath that workspace. Set the task-specific `AEGIS_RECIPE_BASE`, `AEGIS_RECIPE_REPO`, `AEGIS_RECIPE_IMAGE`, `AEGIS_RECIPE_TOOLS`, `AEGIS_RECIPE_SSH` or `AEGIS_RECIPE_LIBRARIES` variables **before sourcing** if a restored workspace has different locations. The underlying wrappers still verify all identities.

Use these verified SSH arguments:

```text
--ssh-client-root /workspace/scratch/b970c68c70bb/runtime/ssh-peers/engines-root
--ssh-library-root /workspace/scratch/b970c68c70bb/runtime/dnssec-peers/engines-root
```

`ssh-recovery/SSH-RECOVERY.json` records seven exact pinned package archives, byte-identical retained package provenance, all 153 extracted filesystem records, the complete 1,660-record DNSSEC library inventory and 17 actual loader-resolved inputs. Verification did not connect to a guest. The existing installer owns the private SSH client key and host pin.

The legacy optical argument is `/workspace/scratch/b970c68c70bb/recovered/aegis-0.4.0-validation-x86_64.iso`, SHA-256 `4347f6c817d3556cd05d7ee8fb9acacf750e704f95efd8348116308352488172`. The distinct source ISO is not selected for that historical validation guard.

## Invocation

First select four values from the completed qualification and matching image receipts:

- `aegis_selected_source`: absolute directory of the completed qualification.
- `aegis_selected_manifest`: SHA-256 of its `frozen-inputs.json`.
- `aegis_selected_controller`: SHA-256 of its `bin/aegis`.
- `aegis_selected_image_manifest`: SHA-256 of the matching engineering12 `IMAGE-MANIFEST.json`.

The functions reject omitted identities and existing result or binding destinations. Read-only input checks do not create result directories, so the same fresh output base can then be used for execution.

```bash
source /workspace/scratch/b970c68c70bb/aegis-checkpoint15/aegis-network-os/docs/validation/m06-continuation16/lifecycle-command-recipes.sh

aegis_managed_family_recipe --check-only \
  "${aegis_selected_source:?Select the completed source qualification}" \
  "${aegis_selected_manifest:?Select its frozen manifest SHA256}" \
  "${aegis_selected_controller:?Select its controller SHA256}" \
  "${aegis_selected_image_manifest:?Select the matching image manifest SHA256}" \
  /workspace/scratch/b970c68c70bb/engineering12-lifecycle/managed

aegis_installer_current_dataset_credentials_recipe bios --check-only \
  "$aegis_selected_source" "$aegis_selected_manifest" \
  "$aegis_selected_controller" "$aegis_selected_image_manifest" \
  /workspace/scratch/b970c68c70bb/engineering12-lifecycle/installed-bios

aegis_installer_current_dataset_credentials_recipe uefi --check-only \
  "$aegis_selected_source" "$aegis_selected_manifest" \
  "$aegis_selected_controller" "$aegis_selected_image_manifest" \
  /workspace/scratch/b970c68c70bb/engineering12-lifecycle/installed-uefi
```

After the exact input checks pass, the corresponding execution calls are:

```bash
aegis_managed_family_recipe --execute \
  "$aegis_selected_source" "$aegis_selected_manifest" \
  "$aegis_selected_controller" "$aegis_selected_image_manifest" \
  /workspace/scratch/b970c68c70bb/engineering12-lifecycle/managed

aegis_installer_current_dataset_credentials_recipe bios --execute \
  "$aegis_selected_source" "$aegis_selected_manifest" \
  "$aegis_selected_controller" "$aegis_selected_image_manifest" \
  /workspace/scratch/b970c68c70bb/engineering12-lifecycle/installed-bios

aegis_installer_current_dataset_credentials_recipe uefi --execute \
  "$aegis_selected_source" "$aegis_selected_manifest" \
  "$aegis_selected_controller" "$aegis_selected_image_manifest" \
  /workspace/scratch/b970c68c70bb/engineering12-lifecycle/installed-uefi
```

The managed recipe uses the recovered source-built service, DNS and core probes, `--core`, 4,096 MiB RAM and one vCPU. The API version expectation remains `0.6.0`; the protected image release identity is separately required to be `0.6.0-engineering12`.

Both installed recipes retain `--verify-state --verify-topology --verify-core --verify-extensions --verify-ssh`, the previous candidate10 optical image, the legacy 0.4 validation ISO, 4,096 MiB RAM, a 4,096 MiB sparse disk and one vCPU. Firmware selects BIOS or UEFI; all 85 original installer assertion ASTs and original nested helper ASTs remain identical.

`aegis_installer_current_dataset_recipe` remains available with the same arguments for the separately reviewed family/optical profile without the additive provider credential observations. The credentials profile is a separate wrapper over that retained profile, so the previous evidence and executable remain intact.

## Credential and dataset scope

The additive credential profile stores then rotates a synthetic provider value, positively observes the benign existing `TERM=linux` environment control in the exact ready root actuator, removes that reference, and proves the marker suppresses the still-present environment. It observes the exact stored value and marker again after the original real disk-only cold boot, using authenticated encrypted exports and unchanged credential revision. There are no external provider calls, injected environment values, extra boots or extra service restarts. No private credential value, passphrase, token, decrypted archive or environment content is written to the reports.

Missing or changed TERM is a failure. The profile does not claim native restoration of a removed marker. The existing update restore fixture already covers restoration and subsequent cold persistence of a stored credential; its pre-restore removal is overwritten by that saved stored value.

The CSV used by these installed profiles is `/workspace/scratch/b970c68c70bb/runtime/native-inputs/current-geo/IP2LOCATION-LITE-DB1.CSV`: 14,072,081 bytes, SHA-256 `9b207eedfff757c9e58d6d5655424ca0ad4af86e69a78148f9384029e37ea714`. Its exact identity is enforced by the separate current-dataset wrapper. The unavailable original 13,825,304-byte supplied CSV is not reproduced by this profile. Original-input wrapper guards and historical results remain unchanged.

## Preparation verification

`INSTALLED-PROVIDER-CREDENTIALS-INDEPENDENT-REVIEW.json` records the independent 20-test inert credential rerun and the recipe checks. The shell passes `bash -n`; ten command-capture cases verified the managed profile and both installed profiles under both check/execute modes and both firmware choices without running any underlying command or guest. These are preparation controls, not native qualification results.
