#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mode=${1:---controller}
./scripts/check-m25.sh "$mode"
for file in appliance/validation/install.sh appliance/buildroot/board/x86_64/overlay/etc/init.d/S40aegis; do sh -n "$file"; done
for file in scripts/build-iso.sh appliance/validation/build-iso.sh; do bash -n "$file"; done
node tests/model-catalog-m26.cjs
if [[ $mode == --controller ]]; then
    cargo test --release --locked --test geo_streaming_m23 geo_ten_million_data_rows -- --ignored --exact
fi
