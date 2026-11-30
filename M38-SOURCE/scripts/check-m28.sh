#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/check-m27.sh "${1:---controller}"
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
cc -std=c11 -Wall -Wextra -Werror -O2 src/nic_features.c tests/nic_features_m28.c -Wl,--wrap=ioctl -o "$temp/nic-test"
"$temp/nic-test"
node tests/offload_ui_m28.cjs
python3 -B scripts/benchmark-m28-forwarding.py --help >/dev/null
python3 -B scripts/benchmark-m28-hardware.py measure --help >/dev/null
