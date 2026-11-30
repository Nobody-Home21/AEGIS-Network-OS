#!/usr/bin/env bash
set -euo pipefail
project=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
version=2026.08.2
archive_sha=bc9497c8e3a734c277e541e2f7fcf9a6275dc92f75bd2f753b05981c54be8705
work=${AEGIS_BUILD_DIR:-"$project/output/buildroot"}
profile=${1:-defense}
case "$profile" in core|defense|configure) ;; *) echo 'Usage: build-appliance.sh [core|defense|configure]' >&2; exit 2;; esac
for tool in make gcc g++ rsync cpio bc perl python3 tar gzip xz curl sha256sum flock readelf; do
    command -v "$tool" >/dev/null || { echo "Missing build prerequisite: $tool" >&2; exit 1; }
done
if [ "$profile" != configure ] && ! command -v qemu-system-x86_64 >/dev/null; then
    echo 'The image root mount check requires qemu-system-x86_64.' >&2
    exit 1
fi
mkdir -p "$work"
work=$(CDPATH= cd -- "$work" && pwd)
exec 9>"$work/.aegis-build.lock"
flock -n 9 || { echo 'Another AEGIS build owns this output directory.' >&2; exit 1; }
requested_profile=$profile
[ "$requested_profile" != configure ] || requested_profile=defense
if [ -d "$work/build/target/usr" ] && [ -f "$work/build/.config" ]; then
    previous_profile=core
    if grep -q '^BR2_PACKAGE_SURICATA=y$' "$work/build/.config"; then previous_profile=defense; fi
    if [ "$previous_profile" != "$requested_profile" ]; then
        echo "This output contains a $previous_profile build; use a separate AEGIS_BUILD_DIR for $requested_profile." >&2
        echo 'Buildroot does not remove files from deselected packages.' >&2
        exit 1
    fi
fi
mkdir -p "$work/downloads" "$work/build"
archive="$work/downloads/buildroot-$version.tar.xz"
if [ ! -f "$archive" ]; then
    curl --fail --location --proto '=https' --tlsv1.2 --retry 3 \
      "https://buildroot.org/downloads/buildroot-$version.tar.xz" -o "$archive.part"
    mv "$archive.part" "$archive"
fi
printf '%s  %s\n' "$archive_sha" "$archive" | sha256sum -c -
source_dir="$work/buildroot-$version"
if [ ! -d "$source_dir" ]; then tar -xf "$archive" -C "$work"; fi
external="$project/appliance/buildroot"
make -C "$source_dir" O="$work/build" BR2_EXTERNAL="$external" aegis_x86_64_defconfig
if [ "$requested_profile" = defense ]; then
    cat "$external/configs/aegis_defense.fragment" >> "$work/build/.config"
    make -C "$source_dir" O="$work/build" BR2_EXTERNAL="$external" olddefconfig
fi
if [ "$profile" = configure ]; then
    echo "Configured Buildroot $version at $work/build; no image built."
    exit 0
fi
build=(make -C "$source_dir" O="$work/build" BR2_EXTERNAL="$external"
       'BR2_WGET=wget -nd -t 3 --timeout=30' -j"${AEGIS_JOBS:-4}")
if [ -f "$work/build/target/usr/bin/aegis" ]; then
    "${build[@]}" aegis-rebuild
fi
"${build[@]}" all
echo "Image: $work/build/images/aegis-x86_64.iso"
echo "Checksums: $work/build/images/SHA256SUMS"
