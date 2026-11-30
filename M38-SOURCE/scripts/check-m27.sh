#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mode=${1:---controller}
bash scripts/check-m26.sh "$mode"
node tests/m27-backup-transfer.cjs
python3 -B scripts/benchmark-m27-geo.py --help >/dev/null
python3 -B appliance/validation/installer-boot-check.py --help >/dev/null
if [[ $mode == --controller ]]; then
    cargo test --release --locked --lib geo::m27_tests::compiled_policy_exact_boundary -- --ignored --exact
    cargo test --release --locked --lib backup::tests::geo_one_gib_legacy_backup_restores_exact_bytes -- --ignored --exact
fi
