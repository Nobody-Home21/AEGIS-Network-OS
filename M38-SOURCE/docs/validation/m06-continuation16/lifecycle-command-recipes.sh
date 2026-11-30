#!/usr/bin/env bash
# Source this file to define recipes. Loading it never starts a guest.
# Source/image authority is supplied explicitly on each invocation. A replaced
# source qualification needs a new caller-selected tuple, not a script edit.

aegis_recipe_base=${AEGIS_RECIPE_BASE:-/workspace/scratch/b970c68c70bb}
aegis_recipe_repo=${AEGIS_RECIPE_REPO:-$aegis_recipe_base/aegis-checkpoint15/aegis-network-os}
aegis_recipe_image=${AEGIS_RECIPE_IMAGE:-$aegis_recipe_base/engineering12}
aegis_recipe_tools=${AEGIS_RECIPE_TOOLS:-$aegis_recipe_base/runtime/tools}
aegis_recipe_ssh=${AEGIS_RECIPE_SSH:-$aegis_recipe_base/runtime/ssh-peers/engines-root}
aegis_recipe_libraries=${AEGIS_RECIPE_LIBRARIES:-$aegis_recipe_base/runtime/dnssec-peers/engines-root}

_aegis_recipe_inputs() {
    if [[ $# != 6 ]]; then
        echo 'Arguments: --check-only|--execute SOURCE_DIR SOURCE_MANIFEST_SHA256 CONTROLLER_SHA256 IMAGE_MANIFEST_SHA256 OUTPUT_BASE' >&2
        return 2
    fi
    case "$1" in --check-only|--execute) ;; *) echo 'An explicit check or execute mode is required' >&2; return 2;; esac
    if [[ "$2" != /* || "$6" != /* ]]; then
        echo 'Explicit source and output paths must be absolute' >&2
        return 2
    fi
    local digest
    for digest in "$3" "$4" "$5"; do
        if [[ ! "$digest" =~ ^[0-9a-f]{64}$ ]]; then
            echo 'Every selected identity must be an explicit SHA-256' >&2
            return 2
        fi
    done
}

_aegis_recipe_fresh() {
    local path
    for path in "$@"; do
        if [[ -e "$path" || -L "$path" ]]; then
            echo "Refusing an existing result/binding destination: $path" >&2
            return 2
        fi
    done
}

aegis_managed_family_recipe() {
    _aegis_recipe_inputs "$@" || return
    local mode=$1 source_run=$2 source_manifest=$3 controller=$4 image_manifest=$5 output_base=$6
    local binding="$output_base/managed-family-bindings" results="$output_base/managed-core"
    _aegis_recipe_fresh "$binding" "$results" || return
    env PYTHONDONTWRITEBYTECODE=1 LC_ALL=C TZ=UTC OMP_THREAD_LIMIT=1 \
      python3 -B "$aegis_recipe_repo/docs/validation/m06-continuation16/run-managed-family-core.py" \
        --source-dir "$source_run" --source-manifest-sha256 "$source_manifest" \
        --controller-sha256 "$controller" --tool-root "$aegis_recipe_tools" \
        --image-dir "$aegis_recipe_image" --image-manifest-sha256 "$image_manifest" \
        --helper-sha256 efb5f3a2a2c268896a2e86f4d651e007f1455a947bcf3fa149c81d5f5eda05cf \
        --binding-dir "$binding" "$mode" -- \
        --tool-root "$aegis_recipe_tools" \
        --iso "$aegis_recipe_image/aegis-validation-x86_64-bios.iso" \
        --controller "$source_run/bin/aegis" \
        --services-probe "$aegis_recipe_base/runtime/native-inputs/probes/services-probe" \
        --dns-query-probe "$aegis_recipe_base/runtime/native-inputs/probes/dns-query-probe" \
        --output-dir "$results" --label engineering --expected-version 0.6.0 --core \
        --core-services-probe "$aegis_recipe_base/runtime/native-inputs/probes/core-m05-services-probe" \
        --memory-mib 4096 --vcpus 1
}

aegis_installer_current_dataset_recipe() {
    if [[ $# != 7 ]]; then
        echo 'Arguments: bios|uefi --check-only|--execute SOURCE_DIR SOURCE_MANIFEST_SHA256 CONTROLLER_SHA256 IMAGE_MANIFEST_SHA256 OUTPUT_BASE' >&2
        return 2
    fi
    local firmware=$1
    case "$firmware" in bios|uefi) ;; *) echo 'Explicit BIOS or UEFI firmware is required' >&2; return 2;; esac
    shift
    _aegis_recipe_inputs "$@" || return
    local mode=$1 source_run=$2 source_manifest=$3 controller=$4 image_manifest=$5 output_base=$6
    local binding="$output_base/installed-$firmware-bindings" results="$output_base/installed-$firmware-results"
    _aegis_recipe_fresh "$binding" "$results" || return
    env PYTHONDONTWRITEBYTECODE=1 LC_ALL=C TZ=UTC OMP_THREAD_LIMIT=1 \
      python3 -B "$aegis_recipe_repo/docs/validation/m06-continuation16/run-installer-lifecycle-current-dataset.py" \
        --source-dir "$source_run" --source-manifest-sha256 "$source_manifest" \
        --controller-sha256 "$controller" \
        --image-dir "$aegis_recipe_image" --image-manifest-sha256 "$image_manifest" \
        --previous-iso "$aegis_recipe_base/recovered/aegis-0.6-engineering-candidate10.iso" \
        --tool-root "$aegis_recipe_tools" --ssh-client-root "$aegis_recipe_ssh" \
        --ssh-library-root "$aegis_recipe_libraries" \
        --helper-sha256 55caff74fa374cc70d604c5afece887bb7e88c534e1b670bd4147b8508c52986 \
        --family-helper-sha256 9da99b26a50fb02fe53b740829b925b1dd8a0da05de3a8b26ddedf3f5386ae81 \
        --binding-dir "$binding" "$mode" -- \
        --tool-root "$aegis_recipe_tools" --image-dir "$aegis_recipe_image" \
        --rootfs "$aegis_recipe_image/rootfs.squashfs" \
        --memory-mib 4096 --disk-size-mib 4096 --vcpus 1 \
        --output "$results" --firmware "$firmware" \
        --verify-state --verify-topology --verify-core --verify-extensions --verify-ssh \
        --geo-csv "$aegis_recipe_base/runtime/native-inputs/current-geo/IP2LOCATION-LITE-DB1.CSV" \
        --ssh-client-root "$aegis_recipe_ssh" --ssh-library-root "$aegis_recipe_libraries" \
        --legacy-iso "$aegis_recipe_base/recovered/aegis-0.4.0-validation-x86_64.iso"
}

# Additive provider checks reuse the original installed cold boot. This profile
# proves stored rotation and removal-marker persistence while TERM remains
# independently present. It does not exercise native restoration of a tombstone.
aegis_installer_current_dataset_credentials_recipe() {
    if [[ $# != 7 ]]; then
        echo 'Arguments: bios|uefi --check-only|--execute SOURCE_DIR SOURCE_MANIFEST_SHA256 CONTROLLER_SHA256 IMAGE_MANIFEST_SHA256 OUTPUT_BASE' >&2
        return 2
    fi
    local firmware=$1
    case "$firmware" in bios|uefi) ;; *) echo 'Explicit BIOS or UEFI firmware is required' >&2; return 2;; esac
    shift
    _aegis_recipe_inputs "$@" || return
    local mode=$1 source_run=$2 source_manifest=$3 controller=$4 image_manifest=$5 output_base=$6
    local binding="$output_base/installed-$firmware-credentials-bindings" results="$output_base/installed-$firmware-credentials-results"
    _aegis_recipe_fresh "$binding" "$results" || return
    env PYTHONDONTWRITEBYTECODE=1 LC_ALL=C TZ=UTC OMP_THREAD_LIMIT=1 \
      python3 -B "$aegis_recipe_repo/docs/validation/m06-continuation16/run-installer-current-dataset-credentials.py" \
        --source-dir "$source_run" --source-manifest-sha256 "$source_manifest" \
        --controller-sha256 "$controller" \
        --image-dir "$aegis_recipe_image" --image-manifest-sha256 "$image_manifest" \
        --previous-iso "$aegis_recipe_base/recovered/aegis-0.6-engineering-candidate10.iso" \
        --tool-root "$aegis_recipe_tools" --ssh-client-root "$aegis_recipe_ssh" \
        --ssh-library-root "$aegis_recipe_libraries" \
        --helper-sha256 55caff74fa374cc70d604c5afece887bb7e88c534e1b670bd4147b8508c52986 \
        --family-helper-sha256 9da99b26a50fb02fe53b740829b925b1dd8a0da05de3a8b26ddedf3f5386ae81 \
        --credential-helper-sha256 bc7b43533c51c02ac64ac715725779c439019c3dcc20d9db051f37bd98f38e06 \
        --binding-dir "$binding" "$mode" -- \
        --tool-root "$aegis_recipe_tools" --image-dir "$aegis_recipe_image" \
        --rootfs "$aegis_recipe_image/rootfs.squashfs" \
        --memory-mib 4096 --disk-size-mib 4096 --vcpus 1 \
        --output "$results" --firmware "$firmware" \
        --verify-state --verify-topology --verify-core --verify-extensions --verify-ssh \
        --geo-csv "$aegis_recipe_base/runtime/native-inputs/current-geo/IP2LOCATION-LITE-DB1.CSV" \
        --ssh-client-root "$aegis_recipe_ssh" --ssh-library-root "$aegis_recipe_libraries" \
        --legacy-iso "$aegis_recipe_base/recovered/aegis-0.4.0-validation-x86_64.iso"
}
