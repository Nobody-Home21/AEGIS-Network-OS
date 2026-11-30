#!/usr/bin/env bash
# Source to define commands only. Guest execution requires an explicit mode and
# a separately authorized VM budget. All source/image/QA identities are arguments.

aegis_qa12_recipe_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$aegis_qa12_recipe_dir/lifecycle-command-recipes.sh"
aegis_qa12_public=${AEGIS_QA12_PUBLIC:-$aegis_recipe_base/runtime/qa12-public}
aegis_qa12_private=${AEGIS_QA12_PRIVATE:-$aegis_recipe_base/runtime/qa12-private}

aegis_qa12_derive_recipe() {
    _aegis_recipe_inputs "$@" || return
    local mode=$1 source_run=$2 source_manifest=$3 controller=$4 image_manifest=$5 output=$6
    _aegis_recipe_fresh "$output" || return
    env PYTHONDONTWRITEBYTECODE=1 LC_ALL=C TZ=UTC OMP_THREAD_LIMIT=1 \
      python3 -B "$aegis_qa12_recipe_dir/prepare-qa12.py" \
        --source-dir "$source_run" --source-manifest-sha256 "$source_manifest" \
        --controller-sha256 "$controller" \
        --image-dir "$aegis_recipe_image" --image-manifest-sha256 "$image_manifest" \
        --tool-root "$aegis_recipe_tools" \
        --previous-iso "$aegis_recipe_base/recovered/aegis-0.6-engineering-candidate10.iso" \
        --public-inputs "$aegis_qa12_public" --output "$output" "$mode"
}

aegis_qa12_lifecycle_recipe() {
    if [[ $# != 10 ]]; then
        echo 'Arguments: bios|uefi --check-only|--execute SOURCE_DIR SOURCE_MANIFEST_SHA256 CONTROLLER_SHA256 IMAGE_MANIFEST_SHA256 QA_DIR QA_BUILDER_SHA256 QA_COMPOSITION_SHA256 OUTPUT' >&2
        return 2
    fi
    local firmware=$1 mode=$2 source_run=$3 source_manifest=$4 controller=$5 image_manifest=$6
    local qa_dir=$7 qa_builder=$8 qa_composition=$9 output=${10}
    case "$firmware" in bios|uefi) ;; *) echo 'Explicit BIOS or UEFI firmware is required' >&2; return 2;; esac
    _aegis_recipe_inputs "$mode" "$source_run" "$source_manifest" "$controller" "$image_manifest" "$output" || return
    if [[ "$qa_dir" != /* || ! "$qa_builder" =~ ^[0-9a-f]{64}$ || ! "$qa_composition" =~ ^[0-9a-f]{64}$ ]]; then
        echo 'An absolute QA directory and exact reviewed builder/composition SHA256 identities are required' >&2
        return 2
    fi
    _aegis_recipe_fresh "$output" || return
    env PYTHONDONTWRITEBYTECODE=1 LC_ALL=C TZ=UTC OMP_THREAD_LIMIT=1 \
      python3 -B "$aegis_qa12_recipe_dir/run-qa12-lifecycle.py" \
        --source-dir "$source_run" --source-manifest-sha256 "$source_manifest" \
        --controller-sha256 "$controller" \
        --image-dir "$aegis_recipe_image" --image-manifest-sha256 "$image_manifest" \
        --tool-root "$aegis_recipe_tools" \
        --previous-iso "$aegis_recipe_base/recovered/aegis-0.6-engineering-candidate10.iso" \
        --public-inputs "$aegis_qa12_public" --qa-dir "$qa_dir" \
        --qa-builder-sha256 "$qa_builder" --qa-composition-sha256 "$qa_composition" \
        --signing-key "$aegis_qa12_private/signing-key.json" \
        --ssh-client-root "$aegis_recipe_ssh" --ssh-library-root "$aegis_recipe_libraries" \
        --firmware "$firmware" --output "$output" "$mode"
}
