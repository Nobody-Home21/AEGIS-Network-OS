#!/usr/bin/env bash
set -euo pipefail
project=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
state=${AEGIS_STATE_DIR:-"$project/.state"}
if [ -n "${AEGIS_BIN:-}" ]; then
    binary=$AEGIS_BIN
    [ -x "$binary" ] || { echo 'AEGIS_BIN must identify an executable controller.' >&2; exit 1; }
else
    command -v cargo >/dev/null || { echo 'Install the Rust/Cargo toolchain to build the current controller.' >&2; exit 1; }
    (cd "$project" && cargo build --release --locked --target-dir target)
    binary="$project/target/release/aegis"
fi
# Older explicitly selected lab executables can still open their original state.
init_help=$("$binary" init --help)
if [[ $init_help == *--autonomous* ]]; then
    "$binary" init --autonomous --state-dir "$state"
else
    "$binary" init --state-dir "$state"
fi
echo 'Open http://127.0.0.1:8088 and sign in as admin / aegis on fresh state.'
echo 'An existing saved administrator password is preserved.'
echo 'Lab mode: the host firewall and network configuration are not modified.'
if [ -n "${AEGIS_EVE_FILE:-}" ]; then
    exec "$binary" serve --state-dir "$state" --listen 127.0.0.1:8088 --eve-file "$AEGIS_EVE_FILE"
fi
exec "$binary" serve --state-dir "$state" --listen 127.0.0.1:8088
