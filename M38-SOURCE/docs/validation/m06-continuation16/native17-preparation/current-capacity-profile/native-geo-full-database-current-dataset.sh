#!/bin/sh
# Diagnostic-only current-supplied CSV capacity profile.
# original_dataset_reproduced:false; no historical-dataset result is implied. The CSV is supplied
# on separate read-only diagnostic media; it is never part of the appliance.
# All CSV parsing, validation, storage and range compilation happen in AEGIS.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
umask 077
[ "${AEGIS_NATIVE_GEO_FULL_DATABASE:-}" = 1 ] || { echo 'explicit guest opt-in required' >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo 'root fixture required' >&2; exit 1; }
[ -f /etc/aegis/appliance ] && [ ! -L /etc/aegis/appliance ] || exit 1
[ "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE ] || exit 1
[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ] || {
    echo 'initial network namespace is forbidden' >&2
    exit 1
}
csv=${AEGIS_NATIVE_GEO_CSV:?absolute path to the diagnostic CSV is required}
case "$csv" in /*) ;; *) echo 'CSV path must be absolute' >&2; exit 1;; esac
[ -f "$csv" ] && [ ! -L "$csv" ] || { echo 'CSV must be an ordinary file' >&2; exit 1; }
expected_digest=9b207eedfff757c9e58d6d5655424ca0ad4af86e69a78148f9384029e37ea714
digest=$(sha256sum "$csv" | awk '{print $1}')
[ "$digest" = "$expected_digest" ] || { echo 'diagnostic CSV identity mismatch' >&2; exit 1; }
[ "$(wc -c < "$csv")" -eq 14072081 ] || exit 1
AEGIS=/usr/bin/aegis
NFT=/usr/sbin/nft
[ -x "$AEGIS" ] && [ -x "$NFT" ] || exit 1
# This fixture may only create its own tables in an otherwise empty child.
tables=$(/bin/busybox timeout 10 "$NFT" list tables)
[ -z "$tables" ] || { echo 'refusing a namespace with preexisting nftables tables' >&2; exit 1; }
fixture_dir=$(mktemp -d /run/aegis-geo-full.XXXXXX)
withdraw_tables() {
    /bin/busybox timeout 10 "$NFT" delete table inet aegis_geo >/dev/null 2>&1 || true
    /bin/busybox timeout 10 "$NFT" delete table inet aegis_qos >/dev/null 2>&1 || true
    /bin/busybox timeout 10 "$NFT" delete table inet aegis >/dev/null 2>&1 || true
    /bin/busybox timeout 10 "$NFT" delete table ip aegis_nat >/dev/null 2>&1 || true
}
cleanup() {
    withdraw_tables
    rm -rf "$fixture_dir"
}
trap cleanup EXIT HUP INT TERM

run_stage() {
    stage=$1
    bound=$2
    shift 2
    start=$(awk '{print $1}' /proc/uptime)
    status=0
    /bin/busybox timeout "$bound" "$@" >"$fixture_dir/$stage.stdout" 2>"$fixture_dir/$stage.stderr" || status=$?
    finish=$(awk '{print $1}' /proc/uptime)
    elapsed=$(awk -v start="$start" -v finish="$finish" 'BEGIN {printf "%.2f", finish-start}')
    if [ "$status" != 0 ]; then
        printf 'FAIL stage=%s status=%s seconds=%s\n' "$stage" "$status" "$elapsed" >&2
        tail -c 16384 "$fixture_dir/$stage.stderr" >&2
        exit 1
    fi
    printf 'PASS stage=%s seconds=%s stdout_bytes=%s\n' "$stage" "$elapsed" "$(wc -c < "$fixture_dir/$stage.stdout")"
}

# nft represents a range either as start-end or one prefix. Both remain one
# comma-separated interval. Do not count the surrounding set's other fields.
count_elements() {
    awk '
        /elements = \{/ {active=1; sub(/^.*elements = \{/, "")}
        active {
            closing=index($0, "}")
            if (closing) $0=substr($0, 1, closing-1)
            gsub(/[[:space:]]/, "")
            if (length($0)) {commas+=gsub(/,/, ""); seen=1}
            if (closing) active=0
        }
        END {if (active) exit 2; print seen ? commas+1 : 0}
    ' "$1"
}

printf 'AEGIS_NATIVE_GEO_FULL_DATABASE_BEGIN csv_sha256=%s csv_bytes=14072081 dataset_profile=current_supplied_csv_native_full_capacity original_dataset_reproduced=false kernel=%s\n' "$digest" "$(uname -r)"
printf 'controller_sha256=%s\n' "$(sha256sum "$AEGIS" | awk '{print $1}')"
run_stage import 180 "$AEGIS" geo-import --state-dir "$fixture_dir/state" --file "$csv" --family ipv4
imported_digest=$(sed -n 's/^  "sha256": "\([a-f0-9]*\)",$/\1/p' "$fixture_dir/import.stdout")
rows=$(sed -n 's/^  "row_count": \([0-9][0-9]*\),$/\1/p' "$fixture_dir/import.stdout")
countries=$(sed -n 's/^  "country_count": \([0-9][0-9]*\),$/\1/p' "$fixture_dir/import.stdout")
unknown=$(sed -n 's/^  "unknown_range_count": \([0-9][0-9]*\),$/\1/p' "$fixture_dir/import.stdout")
[ "$imported_digest" = "$expected_digest" ] && [ "$rows" = 288385 ] && [ "$countries" = 245 ] && [ "$unknown" = 5184 ] || {
    echo 'AEGIS importer summary differs from the frozen input receipt' >&2
    exit 1
}
# Only the validated two-letter catalog is read here, never the CSV itself.
awk -F '"' '/^      "code": "[A-Z][A-Z]",$/ {print $4}' "$fixture_dir/import.stdout" > "$fixture_dir/countries"
[ "$(wc -l < "$fixture_dir/countries")" -eq 245 ] || exit 1
[ "$(sort -u "$fixture_dir/countries" | wc -l)" -eq 245 ] || exit 1
cp "$fixture_dir/state/state.json" "$fixture_dir/initial-state.json"
printf 'PASS internal_import rows=%s countries=%s unknown_ranges=%s source_sha256=%s\n' "$rows" "$countries" "$unknown" "$imported_digest"

default_digest=
for selection in default alternating all restored_default; do
    case "$selection" in
        default|restored_default) : > "$fixture_dir/selected"; expected_countries=0; expected_intervals=0;;
        alternating) awk 'NR % 2 == 1' "$fixture_dir/countries" > "$fixture_dir/selected"; expected_countries=123; expected_intervals=78641;;
        all) cp "$fixture_dir/countries" "$fixture_dir/selected"; expected_countries=245; expected_intervals=5183;;
    esac
    [ "$(wc -l < "$fixture_dir/selected")" -eq "$expected_countries" ] || exit 1
    selected_json=$(awk 'BEGIN {printf "["} {if (NR>1) printf ","; printf "\"%s\"", $0} END {printf "]"}' "$fixture_dir/selected")
    geo_json='{"enabled":true,"database_sha256":"'"$expected_digest"'","ipv6_database_sha256":null,"blocked_countries":'"$selected_json"',"scopes":[{"id":"full_dataset","enabled":true,"chain":"forward","direction":"inbound","interfaces":["wan0"]}],"unknown_action":"allow"}'
    # The private state came from this exact AEGIS CLI invocation. Replace only
    # its one pretty-printed Geo object; fail if that representation changes.
    awk -v replacement="$geo_json" '
        /^    "geo": \{$/ {
            if (inside || ++seen != 1) exit 2
            print "    \"geo\": " replacement ","
            inside=1; next
        }
        inside {if ($0 == "    },") inside=0; next}
        {print}
        END {if (seen != 1 || inside) exit 2}
    ' "$fixture_dir/initial-state.json" > "$fixture_dir/state/candidate-state.json"
    mv "$fixture_dir/state/candidate-state.json" "$fixture_dir/state/state.json"
    run_stage "$selection-compile" 180 "$AEGIS" compile --state-dir "$fixture_dir/state" --output "$fixture_dir/policy.nft"
    awk '/^  set blocked \{/ {inside=1; next} inside {if ($0 == "  }") exit; print}' "$fixture_dir/policy.nft" > "$fixture_dir/compiled-set.nft"
    compiled_intervals=$(count_elements "$fixture_dir/compiled-set.nft")
    [ "$compiled_intervals" -eq "$expected_intervals" ] || { echo 'unexpected compiled interval count' >&2; exit 1; }
    compiled_digest=$(sha256sum "$fixture_dir/policy.nft" | awk '{print $1}')
    case "$selection" in
        default) default_digest=$compiled_digest;;
        restored_default) [ "$compiled_digest" = "$default_digest" ] || { echo 'restoring default choices changed deterministic compilation' >&2; exit 1; };;
    esac
    run_stage "$selection-check" 180 "$NFT" --check --file "$fixture_dir/policy.nft"
    run_stage "$selection-apply" 180 "$NFT" --file "$fixture_dir/policy.nft"
    run_stage "$selection-readback" 90 "$NFT" -nn list set inet aegis_geo blocked
    readback="$fixture_dir/$selection-readback.stdout"
    grep -q 'type ipv4_addr' "$readback" && grep -q 'flags interval' "$readback" || exit 1
    native_intervals=$(count_elements "$readback")
    [ "$native_intervals" -eq "$expected_intervals" ] || {
        printf 'native interval count differs: expected=%s observed=%s\n' "$expected_intervals" "$native_intervals" >&2
        exit 1
    }
    run_stage "$selection-chain" 10 "$NFT" -nn list chain inet aegis_geo forward
    grep -q 'hook forward priority -20; policy accept' "$fixture_dir/$selection-chain.stdout" || exit 1
    grep -q 'geo:full_dataset:blocked' "$fixture_dir/$selection-chain.stdout" || exit 1
    printf 'PASS full_dataset_case=%s selected_countries=%s compiled_intervals=%s native_intervals=%s compiled_bytes=%s compiled_sha256=%s\n' \
        "$selection" "$expected_countries" "$compiled_intervals" "$native_intervals" "$(wc -c < "$fixture_dir/policy.nft")" "$compiled_digest"
done

[ "$(sha256sum "$csv" | awk '{print $1}')" = "$expected_digest" ] || { echo 'diagnostic input changed during execution' >&2; exit 1; }
withdraw_tables
tables=$(/bin/busybox timeout 10 "$NFT" list tables)
[ -z "$tables" ] || { echo 'diagnostic tables remain after withdrawal' >&2; exit 1; }
printf '%s\n' 'AEGIS_NATIVE_GEO_FULL_DATABASE_PASS dataset_profile=current_supplied_csv_native_full_capacity original_dataset_reproduced=false internal_import=1 rows=288385 countries=245 mixed_countries=123 mixed_intervals=78641 all_intervals=5183 native_check=1 native_apply=1 native_readback=1 default_restored=1 input_unchanged=1 isolated_cleanup=1'
