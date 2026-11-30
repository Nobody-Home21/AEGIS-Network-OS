#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mode=${1:---controller}
case "$mode" in --host|--controller) ;; *) echo 'Usage: check-m24.sh [--host|--controller]' >&2; exit 2;; esac
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic src/behavior_model.c tests/behavior_model_test.c -o "$temp/model"
"$temp/model"
"$temp/model" --bench
python3 -B -m unittest discover -s tests -p 'test_m2*.py' -q
for asset in web/*.js; do node --check "$asset"; done
node tests/service-flow.test.cjs
sh -n appliance/buildroot/board/x86_64/overlay/usr/sbin/aegis-sensor-supervise
bash -n scripts/run-lab.sh
if [ "$mode" = --controller ]; then
    cargo test --locked --no-fail-fast
    cargo build --release --locked --target-dir target
    python3 -B tests/m24-controller-smoke.py target/release/aegis
fi
