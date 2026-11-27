#!/usr/bin/env bash
# Build the published AEGIS M28 complete source on x86_64 Ubuntu 24.04 LTS
# (native or WSL2), or Debian 12/13. Run as an ordinary user.
set -Eeuo pipefail

usage() {
    cat <<'HELP'
Build-AEGIS-M28.sh [OPTIONS]
  --archive FILE      M28 complete-source ZIP (default: beside this script)
  --work-dir DIR      Persistent Linux build directory (default: ~/aegis-m28-build)
  --controller-only   Compile and test the controller, skip the appliance ISO
  --host-check        Verify the source, compile/test the C model and check the UI
  --no-install        Use installed tools without apt or toolchain installation
  --forwarding-check   Include the isolated nftables, NFQUEUE and iperf3 benchmark
  --skip-forwarding-check  Omit that benchmark (default full builds run it)
  --full-geo-matrix   Run 18 Geo workloads (1M/5M/10M, both families, three shapes)
  --jobs N            Build parallelism (default: up to 4)
  --rust-version V    Host Rust version (default: 1.100.0; stable also accepted)
  --help              Print usage

Default: install build dependencies, reconstruct and verify the source, run host
checks, Rust tests and the full 10-million-row Geo boundary, build the release controller, exercise both API smoke
tests, build the defense ISO and qualify its BIOS/UEFI boot, consent and recovery paths.
A first full build needs Internet access for apt, Rust, crates and Buildroot
sources. Full-size legacy backup tests need several GiB of available RAM. Allow substantial free disk space for the cross-toolchain and engines.
On WSL2 keep --work-dir in the Linux filesystem; the ZIP can be in Downloads.
Progress and errors are recorded in WORK/logs. Rerun the same command to reuse
the verified source, dependency caches and intermediate compilations.
HELP
}

fail() { printf 'Build stopped: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "Missing command '$1'. Run without --no-install or install the dependency."; }
argument() { [[ $# -ge 2 && -n $2 && $2 != --* ]] || fail "Expected a value after $1"; }
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
archive="$script_dir/AEGIS-M28-Complete-Source.zip"
work="$HOME/aegis-m28-build"
mode=all
full_geo=no
forwarding=auto
install=yes
rust_version=1.100.0
jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)
if (( jobs > 4 )); then jobs=4; fi
while (($#)); do
    case "$1" in
        --archive) argument "$@"; archive=$2; shift 2 ;;
        --work-dir) argument "$@"; work=$2; shift 2 ;;
        --jobs) argument "$@"; jobs=$2; shift 2 ;;
        --rust-version) argument "$@"; rust_version=$2; shift 2 ;;
        --controller-only|--host-check)
            [[ $mode == all ]] || fail 'Select one build mode'
            mode=${1#--}; shift ;;
        --forwarding-check) forwarding=yes; shift ;;
        --skip-forwarding-check) forwarding=no; shift ;;
        --full-geo-matrix) full_geo=yes; shift ;;
        --no-install) install=no; shift ;;
        -h|--help) usage; exit 0 ;;
        *) fail "Unknown option '$1'. Use --help." ;;
    esac
done

if [[ $forwarding == auto ]]; then
    if [[ $mode == all ]]; then forwarding=yes; else forwarding=no; fi
fi
[[ $mode != host-check || $forwarding == no ]] || fail 'Forwarding qualification requires the compiled controller.'
[[ $(uname -sm) == 'Linux x86_64' ]] || fail 'Use an x86_64 Linux build host or x86_64 Ubuntu under WSL2.'
(( EUID != 0 )) || fail 'Run the script as your ordinary account. It invokes sudo only for apt.'
[[ $jobs =~ ^[1-9][0-9]*$ ]] || fail '--jobs must be a positive integer.'
[[ $rust_version == stable || $rust_version =~ ^1\.[0-9]+\.[0-9]+$ ]] || fail 'Expected an exact Rust version or stable.'
[[ -f $archive ]] || fail "Missing M28 ZIP: $archive"
archive=$(realpath -- "$archive")
expected_zip=81dcce4f29745c35643f9bbbeff3265992c0c5a2e5ca512a1637220f6b786723
need sha256sum
mkdir -p -- "$work"
work=$(cd -- "$work" && pwd -P)
[[ $work != / ]] || fail 'Choose a dedicated build directory.'
if [[ $mode == all && $work =~ [[:space:]:] ]]; then fail 'Buildroot needs a Linux build path without whitespace or colons.'; fi
case "$(stat -f -c %T "$work")" in 9p|drvfs|fuseblk|vfat|msdos|exfat|ntfs*) fail 'Choose a Linux filesystem for Unix permissions and symlinks.';; esac
need flock
exec 9>"$work/.m28-build.lock"
flock -n 9 || fail "Another build owns $work"
mkdir -p "$work/logs"
log=$(mktemp "$work/logs/build-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX.log")
exec > >(tee -a "$log") 2>&1
stage=setup
trap 'rc=$?; if ((rc)); then printf "\nFAILED in %s (exit %s). Log: %s\n" "$stage" "$rc" "$log" >&2; fi' EXIT
printf 'Building AEGIS M28 · %s · %s jobs\nBuild root: %s\nLog: %s\n' "$mode" "$jobs" "$work" "$log"
scratch=$(mktemp -d "$work/.m28-run.XXXXXXXX")
cleanup() {
    local rc=$?
    rm -rf -- "$scratch"
    if ((rc)); then printf '\nFAILED in %s (exit %s). Log: %s\n' "$stage" "$rc" "$log" >&2; fi
}
trap cleanup EXIT
# Keep exactly the verified bytes available through bootstrap and extraction.
cp --reflink=auto -- "$archive" "$scratch/release.zip"
archive="$scratch/release.zip"
zip_digest=$(sha256sum <"$archive")
[[ ${zip_digest%% *} == "$expected_zip" ]] || fail 'ZIP checksum differs from the published M28 release.'
identity="$work/.m28-build-input"
if [[ -f $identity ]]; then
    [[ $(cat "$identity") == "$expected_zip" ]] || fail 'This directory belongs to a different release. Choose a new --work-dir.'
else
    for cache in controller-target buildroot-defense; do
        [[ ! -e $work/$cache ]] || fail "Unidentified $cache cache. Choose a new --work-dir."
    done
    printf '%s\n' "$expected_zip" >"$scratch/input"
    mv -- "$scratch/input" "$identity"
fi
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1
base_packages=(ca-certificates coreutils util-linux tar unzip zstd build-essential python3 nodejs)
controller_packages=(curl openssl pkg-config git file)
image_packages=(bc debianutils binutils bison bzip2 cpio diffutils file findutils flex gawk gzip
    libc6-dev-i386 gcc-multilib g++-multilib libelf-dev libssl-dev libncurses-dev
    make patch perl rsync sed unzip wget xz-utils xorriso squashfs-tools qemu-system-x86 qemu-utils ovmf seabios vgabios fdisk e2fsprogs tesseract-ocr tesseract-ocr-eng python3-pil)
if [[ $install == yes ]]; then
    stage='system dependencies'
    need apt-get; need sudo
    packages=("${base_packages[@]}")
    if [[ $mode != host-check ]]; then packages+=("${controller_packages[@]}"); fi
    if [[ $mode == all ]]; then packages+=("${image_packages[@]}"); fi
    if [[ $forwarding == yes ]]; then packages+=(iproute2 nftables suricata iperf3 procps); fi
    sudo apt-get update
    sudo apt-get install -y --no-install-recommends "${packages[@]}"
fi
for cmd in python3 cc node tar zstd unzip sha256sum; do need "$cmd"; done
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,11) else "Python 3.11+ required")'
node -e 'if (Number(process.versions.node.split(".")[0]) < 18) throw Error("Node 18+ required")'

stage='M28 reconstruction and manifest verification'
project="$work/source/aegis-network-os"
package="$scratch/package"
mkdir "$package"
if [[ -d $project ]]; then
    # Always load the verifier and its reference manifest from the authenticated ZIP.
    unzip -q "$archive" VERIFY-AEGIS-M28.py M28-SOURCE-FILE-MANIFEST.json -d "$package"
    python3 "$package/VERIFY-AEGIS-M28.py" "$project"
else
    unzip -q "$archive" -d "$package"
    bash "$package/RECONSTRUCT-AEGIS-M28.sh" "$work/source"
fi

stage='host model, selector and web regressions'
cd "$project"
bash scripts/check-m28.sh --host
if [[ $mode == host-check ]]; then
    printf '\nHost checks passed. Source: %s\nLog: %s\n' "$project" "$log"
    exit 0
fi

stage='host Rust toolchain'
# Private rustup/cargo install keeps the builder independent of login-shell files.
# An existing matching compiler can build without any Rust installation.
system_rust_matches() {
    command -v rustc >/dev/null && command -v cargo >/dev/null || return 1
    local ver
    ver=$(rustc --version | awk '{print $2}')
    [[ $ver == "$rust_version" ]] || {
        [[ $rust_version == stable && $ver =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] &&
        dpkg --compare-versions "$ver" ge 1.88.0
    }
}
if ! system_rust_matches; then
    export CARGO_HOME="$work/tools/cargo" RUSTUP_HOME="$work/tools/rustup"
    rustup_bin="$CARGO_HOME/bin/rustup"
    if [[ $install == yes ]]; then
        need curl
        if [[ ! -x $rustup_bin ]]; then
            url=https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init
            curl_opts=(--fail --show-error --silent --location --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3)
            curl "${curl_opts[@]}" "$url" -o "$scratch/rustup-init"
            curl "${curl_opts[@]}" "$url.sha256" -o "$scratch/rustup.sha256"
            read -r hash _ < "$scratch/rustup.sha256" || [[ -n ${hash:-} ]]
            [[ $hash =~ ^[0-9a-fA-F]{64}$ ]] || fail 'Invalid rustup bootstrap checksum.'
            (cd "$scratch" && printf '%s  rustup-init\n' "$hash" | sha256sum -c -)
            chmod 0700 "$scratch/rustup-init"
            "$scratch/rustup-init" -y --no-modify-path --default-toolchain none --profile minimal
        fi
        "$rustup_bin" toolchain install "$rust_version" --profile minimal --no-self-update
    fi
    [[ -x $rustup_bin ]] || fail "Rust $rust_version is missing. Rerun without --no-install."
    export PATH="$CARGO_HOME/bin:$PATH" RUSTUP_TOOLCHAIN="$rust_version"
    # Resolve the installed toolchain explicitly. The no-install path never asks
    # rustup to install a missing toolchain via an auto-installing proxy.
    "$rustup_bin" which --toolchain "$rust_version" rustc >/dev/null
fi
need cargo; need rustc; need openssl
rustc -Vv
cargo -V
export CARGO_TARGET_DIR="$work/controller-target" CARGO_BUILD_JOBS="$jobs"
stage='locked Rust dependencies'
cargo fetch --locked
stage='Rust test suite'
cargo test --locked --no-fail-fast
stage='Geo CSV 10-million-row acceptance, compilation and overflow'
cargo test --release --locked --test geo_streaming_m23 geo_ten_million_data_rows -- --ignored --exact
stage='1,024 MiB compiled-policy and legacy encrypted backup boundaries'
cargo test --release --locked --lib geo::m27_tests::compiled_policy_exact_boundary -- --ignored --exact
cargo test --release --locked --lib backup::tests::geo_one_gib_legacy_backup_restores_exact_bytes -- --ignored --exact
stage='release controller'
cargo build --release --locked --target-dir "$CARGO_TARGET_DIR"
controller="$CARGO_TARGET_DIR/release/aegis"
"$controller" --version
"$controller" check --config "$project/config/example-policy.json"
stage='loopback controller smoke tests'
python3 -B tests/m24-controller-smoke.py "$controller"
python3 -B tests/m25-controller-smoke.py "$controller"
python3 -B tests/m28-controller-smoke.py "$controller"
sha256sum "$controller"
stage='Geo import and management latency'
mkdir -p "$work/qualification"
bench_sizes=(--rows 2500)
if [[ $full_geo == yes || $mode == all ]]; then bench_sizes=(); fi
python3 -B scripts/benchmark-m27-geo.py --controller "$controller" "${bench_sizes[@]}" --output "$work/qualification/geo.json"
if [[ $forwarding == yes ]]; then
    stage='Protected forwarding benchmark'
    python3 -B scripts/benchmark-m28-forwarding.py --controller "$controller" --output "$work/qualification/forwarding.json"
fi
if [[ $mode == controller-only ]]; then
    printf '\nController build and checks passed.\nController: %s\nLog: %s\n' "$controller" "$log"
    exit 0
fi

stage='Buildroot defense appliance'
export AEGIS_BUILD_DIR="$work/buildroot-defense" AEGIS_JOBS="$jobs"
(
    # WSL may append Windows paths with spaces. Buildroot needs native host
    # tools and provides its own target Rust/Cargo and cross-toolchain.
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
    unset RUSTUP_TOOLCHAIN RUSTUP_HOME CARGO_HOME CARGO_TARGET_DIR CARGO_BUILD_JOBS
    for cmd in make gcc g++ awk rsync cpio bc perl python3 tar gzip xz curl wget \
        sha256sum flock readelf patch which file diff bzip2 bison flex xorriso unsquashfs; do need "$cmd"; done
    bash scripts/build-appliance.sh defense
)
stage='ISO contents and image integrity'
images="$AEGIS_BUILD_DIR/build/images"
iso="$images/aegis-x86_64.iso"
(cd "$images" && sha256sum -c SHA256SUMS)
grep -Fxq 'BR2_PACKAGE_SURICATA=y' "$images/buildroot.config" || fail 'Resolved image lacks the defense profile.'
mkdir "$scratch/boot"
xorriso -osirrox on -indev "$iso" -extract /boot/vmlinuz "$scratch/boot/vmlinuz" \
    -extract /boot/initramfs.gz "$scratch/boot/initramfs.gz" \
    -extract /boot/rootfs.squashfs "$scratch/boot/rootfs.squashfs" \
    -extract /boot/SHA256SUMS "$scratch/boot/SHA256SUMS" -end
(cd "$scratch/boot" && sha256sum -c SHA256SUMS)
xorriso -osirrox on -indev "$iso" -extract /boot/grub/grub.cfg "$scratch/boot/grub.cfg" -end
grep -Eq '^[[:space:]]*linux .*aegis.autoinstall=1 .*aegis.confirmwipe=1' "$scratch/boot/grub.cfg" || fail 'ISO is missing the guarded Install entry.'
unsquashfs -cat "$scratch/boot/rootfs.squashfs" usr/sbin/aegis-auto-install > "$scratch/installer"
cmp "$project/appliance/validation/install.sh" "$scratch/installer"
unsquashfs -cat "$scratch/boot/rootfs.squashfs" etc/aegis/release.json > "$scratch/release.json"
cmp "$project/appliance/buildroot/board/x86_64/overlay/etc/aegis/release.json" "$scratch/release.json"
cmp "$images/bzImage" "$scratch/boot/vmlinuz"
cmp "$images/rootfs.cpio.gz" "$scratch/boot/initramfs.gz"
cmp "$images/rootfs.squashfs" "$scratch/boot/rootfs.squashfs"
controller_hash=$(unsquashfs -cat "$scratch/boot/rootfs.squashfs" usr/bin/aegis | sha256sum)
python3 - "$images/BUILD-MANIFEST.json" "${controller_hash%% *}" <<'PY'
import json, sys
from pathlib import Path
manifest = json.loads(Path(sys.argv[1]).read_text())
if manifest.get('controller_sha256') != sys.argv[2]:
    raise SystemExit('The ISO controller differs from the Buildroot controller manifest')
print('Verified embedded target controller SHA-256', sys.argv[2])
PY
xorriso -indev "$iso" -report_el_torito plain >"$scratch/boot-catalog" 2>&1
for firmware in BIOS UEFI; do
    grep -Eq "El Torito boot img.*[[:space:]]$firmware[[:space:]]+y[[:space:]]" "$scratch/boot-catalog" ||
        fail "Missing bootable $firmware catalog entry"
done
sha256sum "$iso"
stage='Exact-image disk preservation, installation and recovery'
for firmware in bios uefi; do
    /usr/bin/python3 -B appliance/validation/installer-boot-check.py --tool-root / --image-dir "$images" \
        --iso "$iso" --initramfs "$images/rootfs.cpio.gz" --rootfs "$images/rootfs.squashfs" \
        --disk-size-mib 4096 --memory-mib 4096 --vcpus 2 --verify-state --m27-consent --power-cuts \
        --firmware "$firmware" --output "$work/qualification/$firmware"
done
printf '\nBuild and image verification passed.\nHost controller: %s\nDefense ISO: %s\nImage manifest: %s\nLog: %s\n' \
    "$controller" "$iso" "$images/BUILD-MANIFEST.json" "$log"
