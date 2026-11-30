#!/bin/sh
set -eu
board=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
project=$(CDPATH= cd -- "$board/../../../.." && pwd)
stage=$(mktemp -d "$BINARIES_DIR/.aegis-publish.XXXXXX")
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM
python3 "$board/verify-kernel-config.py" --build-dir "$BUILD_DIR" \
    --fragment "$board/linux.fragment" \
    --output "$stage/kernel-configuration-check.json"
# Enforce minimal target dependencies and services against the resolved build;
# abort before creating a bootable ISO on any unexpected desktop component.
python3 "$board/verify-minimal-image.py" --build-dir "$BUILD_DIR" \
    --target "$TARGET_DIR" --output "$stage/minimal-image-check.json"
# Buildroot's complete cpio supplies target owners, device nodes and symlinks.
# Convert it without host mounts to the actual immutable root plus early stage.
input="$BINARIES_DIR/rootfs.cpio.gz"
cache="$BINARIES_DIR/aegis-buildroot-full.cpio.gz"
full_initramfs_hash=$(sha256sum "$input" | cut -d' ' -f1)
# Buildroot and existing consumers use the same public name for the full
# input and early bootstrap. Identify a prior bootstrap before repacking.
for previous in "$BINARIES_DIR/aegis-cpio-input.json" "$BINARIES_DIR/immutable-root-manifest.json"; do
    [ -f "$previous" ] || continue
    expected=$(python3 - "$previous" "$full_initramfs_hash" <<'IDENTITY'
import json, sys
from pathlib import Path
record = json.loads(Path(sys.argv[1]).read_bytes())
if record['files']['initramfs.gz']['sha256'] == sys.argv[2]:
    print(record['input_initramfs_sha256'])
IDENTITY
)
    if [ -n "$expected" ]; then
        if [ ! -f "$cache" ] || [ "$(sha256sum "$cache" | cut -d' ' -f1)" != "$expected" ]; then
            echo 'Full Buildroot cpio unavailable. Regenerate the cpio using the normal Buildroot all target.' >&2
            exit 1
        fi
        input="$cache"
        full_initramfs_hash="$expected"
        break
    fi
done
python3 "$project/appliance/validation/build-squashfs-root.py" \
    --input-initramfs "$input" \
    --expected-input-sha256 "$full_initramfs_hash" \
    --mksquashfs "$HOST_DIR/bin/mksquashfs" --output-dir "$stage/output" \
    --compression-profile "${AEGIS_IMAGE_COMPRESSION_PROFILE:-smallest}"
mv "$stage/output/initramfs.gz" "$stage/rootfs.cpio.gz"
mv "$stage/output/rootfs.squashfs" "$stage/rootfs.squashfs"
mv "$stage/output/BUILD-MANIFEST.json" "$stage/immutable-root-manifest.json"
# The source-built kernel must decode the actual SquashFS superblock. A label
# or a successful mksquashfs exit status is not sufficient evidence.
python3 "$project/scripts/verify-image-compression.py" \
    --root "$stage/rootfs.squashfs" --bootstrap "$stage/rootfs.cpio.gz" \
    --kernel-config "$(find "$BUILD_DIR" -maxdepth 2 -path '*/linux-*/.config' -print -quit)" \
    --profile "${AEGIS_IMAGE_COMPRESSION_PROFILE:-smallest}" \
    --output "$stage/image-compression-check.json"
cp "$BINARIES_DIR/bzImage" "$stage/bzImage"
AEGIS_HOST_TOOLS="$HOST_DIR" AEGIS_TARGET_ROOT="$TARGET_DIR" \
    "$project/scripts/build-iso.sh" "$stage" "$stage/aegis-x86_64.iso"
# A userspace extractor cannot prove that the compiled kernel can mount its loop-backed root.
python3 -B "$project/scripts/verify-guest-root.py" --images "$stage" --output "$stage/guest-root-check.json"
python3 - "$stage" "$TARGET_DIR" "$BUILD_DIR" <<'PY'
import hashlib
import json
from pathlib import Path
import shutil
import sys

images, target, build = map(Path, sys.argv[1:])
kernel_configurations = list(build.glob('linux-*/.config'))
if len(kernel_configurations) != 1:
    raise SystemExit('Exactly one completed Linux configuration is required for image provenance.')
kernel_configuration = kernel_configurations[0]
shutil.copyfile(kernel_configuration, images / 'kernel.config')
shutil.copyfile(build.parent / '.config', images / 'buildroot.config')
patch_proof = kernel_configuration.parent / 'aegis-kernel-patches.json'
if not patch_proof.is_file():
    raise SystemExit('The completed source kernel must carry its exact AEGIS patch verification.')
shutil.copyfile(patch_proof, images / 'kernel-patches.json')
def digest(path):
    result = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(chunk)
    return result.hexdigest()
files = {name: {'bytes': (images / name).stat().st_size,
                'sha256': digest(images / name)}
         for name in ['aegis-x86_64.iso', 'bzImage', 'rootfs.cpio.gz', 'rootfs.squashfs',
                      'kernel.config', 'buildroot.config', 'kernel-configuration-check.json', 'minimal-image-check.json', 'kernel-patches.json', 'image-compression-check.json', 'guest-root-check.json']}
manifest = {'kind': 'source-built-buildroot-appliance',
            'release': json.loads((target / 'etc/aegis/release.json').read_text()),
            'runtime_root': 'verified-read-only-squashfs',
            'compression': json.loads((images / 'image-compression-check.json').read_text())['compression'],
            'firmware_entries': ['bios', 'uefi'],
            'boot_compatibility': 'aegis-x86_64-grub-v1',
            'configuration_sha256': digest(build.parent / '.config'),
            'kernel_configuration_sha256': digest(kernel_configuration),
            'kernel_release': (kernel_configuration.parent / 'include/config/kernel.release').read_text().strip(),
            'kernel_patches': json.loads(patch_proof.read_text()),
            'controller_sha256': digest(target / 'usr/bin/aegis'),
            'files': files,
            'boot_validation': 'guest kernel mounted the optical root; separate firmware gates required'}
(images / 'BUILD-MANIFEST.json').write_text(json.dumps(manifest, indent=2) + '\n')
PY
(
  cd "$stage"
  sha256sum aegis-x86_64.iso bzImage rootfs.cpio.gz rootfs.squashfs kernel.config buildroot.config kernel-configuration-check.json minimal-image-check.json kernel-patches.json immutable-root-manifest.json guest-root-check.json image-compression-check.json BUILD-MANIFEST.json > SHA256SUMS
)
# Publish only after all gates succeed. Keep a verified full input for direct
# retries. The checksums are the completion marker for this generation.
if [ "$input" != "$cache" ]; then
    cp "$input" "$stage/full.cpio.gz"
    [ "$(sha256sum "$stage/full.cpio.gz" | cut -d' ' -f1)" = "$full_initramfs_hash" ]
    mv -fT "$stage/full.cpio.gz" "$cache"
fi
cp "$stage/immutable-root-manifest.json" "$stage/cpio-input.json"
mv -fT "$stage/cpio-input.json" "$BINARIES_DIR/aegis-cpio-input.json"
rm -f "$BINARIES_DIR/SHA256SUMS"
for file in rootfs.cpio.gz immutable-root-manifest.json rootfs.squashfs kernel.config buildroot.config \
            kernel-configuration-check.json minimal-image-check.json kernel-patches.json \
            guest-root-check.json image-compression-check.json BUILD-MANIFEST.json aegis-x86_64.iso SHA256SUMS; do
    mv -fT "$stage/$file" "$BINARIES_DIR/$file"
done
