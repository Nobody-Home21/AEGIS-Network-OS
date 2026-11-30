#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mode=${1:---controller}
case "$mode" in --host|--controller) ;; *) echo 'Usage: check-m25.sh [--host|--controller]' >&2; exit 2;; esac
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
cc -std=c11 -Wall -Wextra -Werror -pedantic -O2 src/autonomy.c tests/autonomy_selector_test.c -o "$temp/quorum"
"$temp/quorum"
"$temp/quorum" --bench
node tests/autonomy-ui.test.cjs
sh -n appliance/buildroot/board/x86_64/overlay/etc/init.d/S40aegis
./scripts/check-m24.sh "$mode"
if [ "$mode" = --controller ]; then
    python3 -B tests/m25-controller-smoke.py target/release/aegis
fi
