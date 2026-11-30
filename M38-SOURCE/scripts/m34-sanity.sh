#!/bin/sh
# M34 non-destructive regression plus optional strict environment qualification.
set -eu
cd "$(dirname "$0")/.."
echo 'AEGIS M34 dual-stack source regression (non-destructive)'
sh scripts/m33-sanity.sh
python3 -B -m unittest discover -s tests/m34 -q
python3 -B -m py_compile scripts/m34-anchor-gateway.py scripts/m34-anchor-health.py
node --check web/sdwan-ui.js
node --test tests/m34-sdwan-ui.test.cjs
if [ "${1:-}" = '--strict' ]; then
  for tool in cargo rustc nft ip wg iperf3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      echo "BLOCKED: strict native qualification needs $tool" >&2
      exit 3
    fi
  done
  cargo test --locked --test m33_sdwan_integration
  cargo test --locked --test m34_sdwan_integration
  cargo test --locked --lib sdwan
  cargo test --locked --lib sdwan_dualstack
  if [ -z "${AEGIS_M34_NFT_POLICY_FILE:-}" ] || [ ! -f "$AEGIS_M34_NFT_POLICY_FILE" ]; then
    echo 'BLOCKED: strict nft qualification needs AEGIS_M34_NFT_POLICY_FILE from compiled native policy' >&2
    exit 3
  fi
  nft -c -f "$AEGIS_M34_NFT_POLICY_FILE"
  if [ -z "${AEGIS_M34_ANCHOR_RULES_FILE:-}" ] || [ ! -f "$AEGIS_M34_ANCHOR_RULES_FILE" ]; then
    echo 'BLOCKED: strict nft qualification needs AEGIS_M34_ANCHOR_RULES_FILE' >&2
    exit 3
  fi
  nft -c -f "$AEGIS_M34_ANCHOR_RULES_FILE"
  echo 'PASS: native build and nft syntax checked; separate real dataplane and ISP continuity lab still mandatory.'
else
  echo 'PASS: source regression; BLOCKED/UNRUN: Rust, nftables runtime and real multi-WAN continuity.'
fi
