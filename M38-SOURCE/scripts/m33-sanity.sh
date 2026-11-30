#!/bin/sh
# Deterministic M33 source regression runner. No privileged mutations.
set -eu
cd "$(dirname "$0")/.."
printf '%s\n' 'AEGIS M33 source sanity (non-destructive)'
for tool in python3 node; do
    if ! command -v "$tool" >/dev/null 2>&1; then echo "BLOCKED: required $tool unavailable" >&2; exit 3; fi
done
for suite in m29 m30 m31 m32 m33; do
    python3 -B -m unittest discover -s "tests/$suite" -q
done
node --check web/app.js
node --check web/sdwan-ui.js
node --test tests/m32-bond-ui.test.cjs tests/m33-sdwan-ui.test.cjs
python3 -B -m py_compile scripts/aegis-m32-ai-engine.py
sh -n appliance/buildroot/board/x86_64/overlay/etc/init.d/S40aegis
sh -n appliance/buildroot/board/x86_64/overlay/etc/init.d/S43aegis-ai-operator
printf '%s\n' 'PASS: source tests; NOTE: Rust and nftables runtime must be checked separately.'
if [ "${1:-}" = '--strict' ]; then
    for tool in cargo nft ip wg conntrackd keepalived iperf3; do
        if ! command -v "$tool" >/dev/null 2>&1; then echo "BLOCKED: strict qualification requires $tool" >&2; exit 3; fi
    done
    cargo test --locked --test m33_sdwan_integration
    cargo test --locked --lib sdwan
    # The nft check must run against a compiled M33 policy in a dedicated lab.
    echo 'Software checks pass; strict validation still REQUIRES dedicated live two-WAN testing.'
fi
