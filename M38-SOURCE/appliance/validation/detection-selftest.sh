#!/bin/sh
# Disposable guest only: real authenticated rule API, UID-isolated validation,
# NFQUEUE sensor supervision/reload and reversible service-policy changes.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
stat() { "${AEGIS_TEST_BUSYBOX:-busybox}" stat "$@"; }
umask 077
state=/var/lib/aegis/controller
run=/run/aegis
testdir=/run/aegis-detection-test
mkdir -p "$testdir"
chmod 0700 "$testdir"
printf 'Authorization: Bearer %s\n' "$(cat "$state/token")" >"$testdir/auth"
url="https://127.0.0.1:$(cat "$run/https-port")"
checks=0
check() { if "$@"; then checks=$((checks+1)); echo "DETECTION PASS $checks: $*"; else echo "DETECTION FAIL: $*"; return 1; fi; }
api() {
    method=$1; route=$2; input=$3; output=$4
    if [ "$input" = - ]; then
        /usr/bin/curl --silent --show-error --fail-with-body --max-time 30 --cacert "$state/tls/server.crt" -H @"$testdir/auth" -X "$method" "$url/api/$route" -o "$output"
    else
        /usr/bin/curl --silent --show-error --fail-with-body --max-time 30 --cacert "$state/tls/server.crt" -H @"$testdir/auth" -H 'Content-Type: application/json' -X "$method" --data-binary @"$input" "$url/api/$route" -o "$output"
    fi
}
number() { sed -n "s/.*\"$2\":\([0-9][0-9]*\).*/\1/p" "$1"; }
identity() { sed -n "s/.*\"$2\":\"\([a-zA-Z0-9_-][a-zA-Z0-9_-]*\)\".*/\1/p" "$1"; }
api GET detection - "$testdir/status"
revision=$(number "$testdir/status" revision)
case "$revision" in ''|*[!0-9]*) exit 1;; esac
printf '{"expected_revision":%s,"source_id":"manual","label":"Rejected duplicate guest SIDs","rules":"alert icmp any any -> any any (sid:9000001;)\\nalert icmp any any -> any any (sid:9000001;)\\n"}\n' "$revision" >"$testdir/bad"
code=$(/usr/bin/curl --silent --max-time 30 --cacert "$state/tls/server.crt" -H @"$testdir/auth" -H 'Content-Type: application/json' --data-binary @"$testdir/bad" "$url/api/detection/stage" -o "$testdir/bad-result" -w '%{http_code}')
check test "$code" = 422
{
    printf '{"expected_revision":%s,"source_id":"manual","label":"Guest native validation","rules":"' "$revision"
    awk 'BEGIN {for(i=1;i<=256;i++) printf "alert icmp any any -> any any (msg:\\\"Synthetic guest inspection\\\"; sid:%d; rev:1;)\\n",9000000+i}'
    printf '"}\n'
} >"$testdir/candidate"
# A compiled observer avoids shell fork/scan latency missing a short-lived
# validator. It only reads the real process identity; it does not replace the
# product validator or change its lifetime, permissions, inputs or result.
rm -f "$testdir/observer-ready" "$testdir/validator-identity"
/run/verify/control-probe validator &
observer=$!
attempt=0
while [ ! -s "$testdir/observer-ready" ] && [ "$attempt" -lt 100 ]; do
    attempt=$((attempt+1)); sleep 0.05
done
check test -s "$testdir/observer-ready"
if ! api POST detection/stage "$testdir/candidate" "$testdir/staged"; then
    cat "$testdir/staged" 2>/dev/null || true
    kill "$observer" 2>/dev/null || true
    wait "$observer" 2>/dev/null || true
    exit 1
fi
check wait "$observer"
check test -s "$testdir/validator-identity"
for field in CapEff CapPrm CapAmb; do check grep -Eq "^$field:[[:space:]]+0+$" "$testdir/validator-identity"; done
check grep -Eq '^NoNewPrivs:[[:space:]]+1$' "$testdir/validator-identity"
check grep -q '"engine":"suricata_test"' "$testdir/staged"
revision=$(number "$testdir/staged" revision)
candidate=$(identity "$testdir/staged" id)
printf '{"expected_revision":%s,"candidate_id":"%s"}\n' "$revision" "$candidate" >"$testdir/activate"
check api POST detection/activate "$testdir/activate" "$testdir/activated"
first_hash=$(sha256sum "$state/sensor/local.rules" | cut -d ' ' -f 1)

sensor_change() {
    enabled=$1
    api GET status - "$testdir/controller"
    policy_revision=$(number "$testdir/controller" policy_revision)
    old_pid=$(cat "$run/controller.pid")
    printf '{"enabled":%s,"expected_policy_revision":%s}\n' "$enabled" "$policy_revision" >"$testdir/sensor"
    api POST detection/sensor "$testdir/sensor" "$testdir/sensor-result"
    commit=$(identity "$testdir/sensor-result" commit_id)
    case "$commit" in ''|*[!a-zA-Z0-9_-]*) echo 'Missing inspection transaction identity'; return 1;; esac
    attempt=0;ready=0
    while [ "$attempt" -lt 90 ]; do
        if [ -s "$run/controller.pid" ] && [ "$(cat "$run/controller.pid")" != "$old_pid" ] &&
           api GET status - "$testdir/controller" 2>/dev/null; then ready=1; break; fi
        attempt=$((attempt+1));sleep 1
    done
    [ "$ready" = 1 ] || return 1
    printf '{"id":"%s"}\n' "$commit" >"$testdir/confirm"
    api POST network/confirm "$testdir/confirm" "$testdir/confirmed"
}
check sensor_change true
pid=$(cat "$run/sensor.pid")
hardening_ready() {
    observed_pid=$1; attempt=0
    while [ "$attempt" -lt 35 ]; do
        if aegis sensor-inspect --pid "$observed_pid" --queue "$(cat "$run/ips-queue")" >"$testdir/authority" 2>"$testdir/authority-error"; then return 0; fi
        kill -0 "$observed_pid" 2>/dev/null || break
        attempt=$((attempt+1)); sleep 1
    done
    cat "$testdir/authority-error" "$run/sensor-status.json" /var/log/suricata/sensor.log 2>/dev/null || true
    return 1
}
check hardening_ready "$pid"
check grep -Eq '^Uid:[[:space:]]+65530[[:space:]]+65530[[:space:]]+65530[[:space:]]+65530$' "/proc/$pid/status"
check grep -Eq '^Gid:[[:space:]]+65530[[:space:]]+65530[[:space:]]+65530[[:space:]]+65530$' "/proc/$pid/status"
check grep -Eq '^CapEff:[[:space:]]+0*801000$' "/proc/$pid/status"
check grep -Eq '^CapPrm:[[:space:]]+0*801000$' "/proc/$pid/status"
for field in CapInh CapBnd CapAmb; do check grep -Eq "^$field:[[:space:]]+0+$" "/proc/$pid/status"; done
check grep -Eq '^NoNewPrivs:[[:space:]]+1$' "/proc/$pid/status"
check awk '/^Max processes/ {found=($3==0 && $4==0)} END {exit !found}' "/proc/$pid/limits"
check grep -q '"queue_socket_owned":true' "$testdir/authority"
check grep -q '"no_new_privs":true' "$testdir/authority"
reject_wrong_queue() {
    q=$(cat "$run/ips-queue"); q=$(((q+1)%65536))
    ! aegis sensor-inspect --pid "$pid" --queue "$q" >"$testdir/wrong-queue" 2>&1
}
check reject_wrong_queue
echo 'SENSOR AUTHORITY: pinned Suricata NFQUEUE retains CAP_NET_ADMIN and CAP_SYS_NICE.'
grep -E '^(Uid|Gid|CapEff|CapPrm|CapInh|CapBnd|CapAmb|NoNewPrivs):' "/proc/$pid/status"
cat "$testdir/authority"
check test "$(stat -c %u /var/log/suricata)" = 0
check test "$(stat -c %a /var/log/suricata)" = 750

current_rules() {
    expected=$1;attempt=0
    while [ "$attempt" -lt 40 ]; do
        if api GET detection - "$testdir/status" && grep -q '"running_current_rules":true' "$testdir/status" &&
           grep -q "\"rules_sha256\":\"$expected\"" "$testdir/status"; then return 0; fi
        attempt=$((attempt+1));sleep 1
    done
    cat "$run/sensor-validation.log" "$run/sensor-status.json" /var/log/suricata/sensor.log 2>/dev/null || true
    return 1
}
check current_rules "$first_hash"
# Observe real operational EVE bytes through the real status API. This fixture
# never supplies statistics to the appliance. The small selector only reads
# known object/scalar paths in generated JSON and respects quoted braces.
cat >"$testdir/stat-fields.awk" <<'AWK'
function member(text, key, i, c, depth, ending, escaped, j) {
    depth = 0
    for (i = 1; i <= length(text); i++) {
        c = substr(text, i, 1)
        if (c == "{") depth++
        else if (c == "[") depth++
        else if (c == "}" || c == "]") depth--
        else if (c == "\"") {
            escaped = 0
            for (ending = i+1; ending <= length(text); ending++) {
                c = substr(text, ending, 1)
                if (escaped) escaped = 0
                else if (c == "\\") escaped = 1
                else if (c == "\"") break
            }
            if (depth == 1 && substr(text, i+1, ending-i-1) == key) {
                j = ending+1
                while (substr(text, j, 1) ~ /[ \t\r\n]/) j++
                if (substr(text, j, 1) == ":") {
                    j++
                    while (substr(text, j, 1) ~ /[ \t\r\n]/) j++
                    return j
                }
            }
            i = ending
        }
    }
    return 0
}
function object(text, key, start, i, c, depth, quoted, escaped) {
    start = member(text, key)
    if (!start || substr(text, start, 1) != "{") return ""
    depth = quoted = escaped = 0
    for (i = start; i <= length(text); i++) {
        c = substr(text, i, 1)
        if (quoted) {
            if (escaped) escaped = 0
            else if (c == "\\") escaped = 1
            else if (c == "\"") quoted = 0
        } else if (c == "\"") quoted = 1
        else if (c == "{") depth++
        else if (c == "}" && --depth == 0) return substr(text, start, i-start+1)
    }
    return ""
}
function scalar(text, key, start, result) {
    start = member(text, key)
    if (!start) return "MISSING"
    result = substr(text, start)
    if (!match(result, /^(null|true|false|[0-9]+|"[^"]*")/)) return "MISSING"
    result = substr(result, RSTART, RLENGTH)
    sub(/^"/, "", result); sub(/"$/, "", result)
    return result
}
function nullable(text, key, value) {
    value = scalar(text, key)
    return value == "MISSING" ? "null" : value
}
{
    if (mode == "source") {
        if (scalar($0, "event_type") != "stats") exit 1
        s = object($0, "stats"); d = object(s, "decoder"); c = object(s, "capture")
        print "sensor_uptime_seconds=" scalar(s, "uptime")
        print "decoder_packets=" scalar(d, "pkts")
        print "decoder_bytes=" nullable(d, "bytes")
        print "capture_kernel_packets=" nullable(c, "kernel_packets")
        print "capture_kernel_drops=" nullable(c, "kernel_drops")
        print "capture_kernel_ifdrops=" nullable(c, "kernel_ifdrops")
        print "capture_errors=" nullable(c, "errors")
        print "tcp_reassembly_gaps=" nullable(object(s, "tcp"), "reassembly_gap")
        print "ips_nfq_errors=" nullable(object(object(s, "ips"), "drop_reason"), "nfq_error")
        next
    }
    h = object(object($0, "telemetry"), "sensor")
    if (h == "") exit 1
    if (mode == "object") { print h; next }
    n = split("assessment source_epoch last_stats_received_at last_stats_source_at source_age_seconds receive_age_seconds stale_after_seconds sensor_uptime_seconds valid_samples_in_epoch sample_sha256 clock_anomaly", keys, " ")
    for (i = 1; i <= n; i++) print keys[i] "=" scalar(h, keys[i])
    n = split("capture_kernel_packets capture_kernel_drops capture_kernel_ifdrops capture_errors decoder_packets decoder_bytes tcp_reassembly_gaps ips_nfq_errors", keys, " ")
    totals = object(h, "totals"); deltas = object(h, "deltas")
    for (i = 1; i <= n; i++) {
        print "totals." keys[i] "=" scalar(totals, keys[i])
        print "deltas." keys[i] "=" scalar(deltas, keys[i])
    }
}
AWK
stat_field() { awk -F= -v key="$2" '$1 == key {print $2; exit}' "$1"; }
stats_match() {
    stats_assessment=$(stat_field "$testdir/stat-fields" assessment)
    case "$stats_assessment" in baseline|fresh) ;; *) return 1;; esac
    stats_epoch=$(stat_field "$testdir/stat-fields" source_epoch)
    stats_source=$(stat_field "$testdir/stat-fields" last_stats_source_at)
    stats_received=$(stat_field "$testdir/stat-fields" last_stats_received_at)
    stats_source_age=$(stat_field "$testdir/stat-fields" source_age_seconds)
    stats_receive_age=$(stat_field "$testdir/stat-fields" receive_age_seconds)
    stats_samples=$(stat_field "$testdir/stat-fields" valid_samples_in_epoch)
    for stats_value in "$stats_epoch" "$stats_source" "$stats_received" "$stats_source_age" "$stats_receive_age" "$stats_samples"; do
        case "$stats_value" in ''|*[!0-9]*) return 1;; esac
    done
    stats_now=$(date +%s)
    [ "$stats_epoch" -gt "$stats_after_epoch" ] && [ "$stats_source" -gt "$stats_after_source" ] &&
      [ "$stats_received" -gt 0 ] && [ "$stats_received" -le "$stats_now" ] &&
      [ "$stats_source" -le "$((stats_now+5))" ] && [ "$((stats_now-stats_source))" -le 35 ] &&
      [ "$stats_source_age" -le 35 ] && [ "$stats_receive_age" -le 35 ] && [ "$stats_samples" -ge 1 ] &&
      [ "$(stat_field "$testdir/stat-fields" stale_after_seconds)" = 35 ] &&
      [ "$(stat_field "$testdir/stat-fields" clock_anomaly)" = false ] || return 1
    stats_digest=$(stat_field "$testdir/stat-fields" sample_sha256)
    printf '%s\n' "$stats_digest" | grep -Eq '^[0-9a-f]{64}$' || return 1
    rm -f "$testdir/actual-stats.json"
    # The reader hashes a record without its newline. Search only the final
    # bounded MiB and eight actual stats records, retaining exactly a match.
    "${AEGIS_TEST_BUSYBOX:-busybox}" tail -c 1048576 /var/log/suricata/eve.json |
      grep -E '"event_type"[[:space:]]*:[[:space:]]*"stats"' | tail -n 8 |
      while IFS= read -r stats_line; do
          if [ "$(printf '%s' "$stats_line" | sha256sum | cut -d ' ' -f 1)" = "$stats_digest" ]; then
              printf '%s\n' "$stats_line" >"$testdir/actual-stats.json"
              break
          fi
      done
    [ -s "$testdir/actual-stats.json" ] || return 1
    awk -v mode=source -f "$testdir/stat-fields.awk" "$testdir/actual-stats.json" >"$testdir/source-fields" || return 1
    stats_decoded=$(stat_field "$testdir/source-fields" decoder_packets)
    case "$stats_decoded" in ''|*[!0-9]*) return 1;; esac
    [ "$(stat_field "$testdir/source-fields" sensor_uptime_seconds)" = "$(stat_field "$testdir/stat-fields" sensor_uptime_seconds)" ] || return 1
    stats_missing=0
    for stats_key in capture_kernel_packets capture_kernel_drops capture_kernel_ifdrops capture_errors decoder_packets decoder_bytes tcp_reassembly_gaps ips_nfq_errors; do
        stats_raw=$(stat_field "$testdir/source-fields" "$stats_key")
        [ "$stats_raw" = "$(stat_field "$testdir/stat-fields" "totals.$stats_key")" ] || return 1
        if [ "$stats_raw" = null ]; then
            [ "$(stat_field "$testdir/stat-fields" "deltas.$stats_key")" = null ] || return 1
            stats_missing=$((stats_missing+1))
        fi
    done
    return 0
}
live_stats() {
    stats_after_epoch=$1; stats_after_source=$2; stats_label=$3
    stats_deadline=$(($(date +%s)+35))
    while [ "$(date +%s)" -le "$stats_deadline" ]; do
        if /usr/bin/curl --silent --fail-with-body --max-time 5 --cacert "$state/tls/server.crt" -H @"$testdir/auth" "$url/api/status" -o "$testdir/stat-status.json" &&
           awk -v mode=health -f "$testdir/stat-fields.awk" "$testdir/stat-status.json" >"$testdir/stat-fields" && stats_match; then
            echo "SENSOR LIVE STATS $stats_label: actual EVE SHA256=$stats_digest decoded_packets=$stats_decoded missing_counters=$stats_missing source_epoch=$stats_epoch"
            awk -v mode=object -f "$testdir/stat-fields.awk" "$testdir/stat-status.json" | "${AEGIS_TEST_BUSYBOX:-busybox}" head -c 8192
            printf '\n'
            return 0
        fi
        sleep 1
    done
    cat "$testdir/stat-fields" "$testdir/source-fields" 2>/dev/null || true
    return 1
}
check live_stats 0 0 before_restart
first_stats_epoch=$stats_epoch
first_stats_source=$stats_source
# A stopped sensor must lose its healthy claim and be replaced independently,
# without accepting a client-supplied health Boolean or modifying fail mode.
stopped_pid=$pid
check kill -STOP "$stopped_pid"
sensor_restarted() {
    attempt=0
    while [ "$attempt" -lt 35 ]; do
        if [ -s "$run/sensor.pid" ] && [ "$(cat "$run/sensor.pid")" != "$stopped_pid" ]; then return 0; fi
        attempt=$((attempt+1)); sleep 1
    done
    return 1
}
check sensor_restarted
pid=$(cat "$run/sensor.pid")
check hardening_ready "$pid"
check current_rules "$first_hash"
check grep -q '"hardening_verified":true' "$run/sensor-status.json"
check live_stats "$first_stats_epoch" "$first_stats_source" after_restart
check test "$stats_epoch" -gt "$first_stats_epoch"
check test "$stats_source" -gt "$first_stats_source"
revision=$(number "$testdir/status" revision)
printf '{"expected_revision":%s,"source_id":"manual","label":"Guest reload candidate","rules":"alert icmp any any -> any any (msg:\"Synthetic reload\"; sid:9900001; rev:1;)\\n"}\n' "$revision" >"$testdir/second"
check api POST detection/stage "$testdir/second" "$testdir/staged"
revision=$(number "$testdir/staged" revision);candidate=$(identity "$testdir/staged" id)
printf '{"expected_revision":%s,"candidate_id":"%s"}\n' "$revision" "$candidate" >"$testdir/activate"
check api POST detection/activate "$testdir/activate" "$testdir/activated"
second_hash=$(sha256sum "$state/sensor/local.rules" | cut -d ' ' -f 1)
check test "$first_hash" != "$second_hash"
check current_rules "$second_hash"
check test "$(cat "$run/sensor.pid")" != "$pid"
revision=$(number "$testdir/status" revision)
printf '{"expected_revision":%s}\n' "$revision" >"$testdir/rollback"
check api POST detection/rollback "$testdir/rollback" "$testdir/rolled-back"
check current_rules "$first_hash"
check sensor_change false
check test ! -s "$run/sensor.pid"
echo "AEGIS_DETECTION_CHECKS=$checks"
echo AEGIS_DETECTION_GUEST_PASS
