#!/bin/sh
# Verify a root appliance broker spawns its model worker without root authority.
# The endpoint is an in-guest mock that returns an explicit abstention.
set -eu
stat() { "${AEGIS_TEST_BUSYBOX:-busybox}" stat "$@"; }
state=/run/controller-check
umask 077
printf 'Authorization: Bearer %s\n' "$(cat "$state/token")" >/run/worker-auth.header
aegis actuator --state-dir "$state" --socket /run/worker-control/control.sock --apply >/run/worker-controller.log 2>&1 &
broker_pid=$!
web_pid=""
tls_pid=""
tls_handler=""
trap 'kill "$broker_pid" ${web_pid:-} ${tls_pid:-} ${tls_handler:-} 2>/dev/null || true' EXIT
for attempt in 1 2 3 4 5 6 7 8 9 10; do [ ! -S /run/worker-control/control.sock ] || break; sleep 0.2; done
aegis web --socket /run/worker-control/control.sock --listen 127.0.0.1:18080 >/run/worker-web.log 2>&1 &
web_pid=$!
ready=0
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if /usr/bin/curl --silent --fail --max-time 1 http://127.0.0.1:18080/healthz >/dev/null; then ready=1; break; fi
    sleep 1
done
[ "$ready" = 1 ] || { cat /run/worker-controller.log; exit 1; }
echo 'FOOTPRINT: live controller, inline sensor stopped (KiB)'
grep -E '^(MemTotal|MemAvailable):' /proc/meminfo
grep -E '^(Name|VmRSS):' "/proc/$broker_pid/status"
/usr/bin/curl --silent --fail -H @/run/worker-auth.header http://127.0.0.1:18080/api/status >/run/worker-status.json
generation=$(sed -n 's/.*"generation":\([0-9][0-9]*\).*/\1/p' /run/worker-status.json)
case "$generation" in ''|*[!0-9]*) echo 'FAIL: missing generation'; exit 1;; esac
printf '{"expected_generation":%s,"providers":[{"id":"guest-mock","kind":"ollama","base_url":"http://127.0.0.1:11434","model":"test-only","allow_insecure_http":true,"timeout_seconds":15}]}\n' "$generation" >/run/worker-provider.json
/usr/bin/curl --silent --fail -X PUT -H @/run/worker-auth.header -H 'Content-Type: application/json' --data-binary @/run/worker-provider.json http://127.0.0.1:18080/api/providers >/run/worker-provider-result.json
cat >/run/worker-mock <<'EOF'
#!/bin/sh
length=0
while IFS= read -r line; do
    line=$(printf '%s' "$line" | tr -d '\r')
    [ -n "$line" ] || break
    case "$line" in [Cc]ontent-[Ll]ength:*) length=$(printf '%s' "$line" | sed 's/[^:]*: *//');; esac
done
case "$length" in ''|*[!0-9]*) exit 1;; esac
dd bs=1 count="$length" of=/dev/null 2>/dev/null
sleep 5
body='{"done":true,"message":{"role":"assistant","content":"{\"id\":\"guest-abstain\",\"policy_revision\":1,\"action\":\"abstain\",\"target\":\"\",\"duration_seconds\":0,\"reason\":\"Harmless guest privilege test\",\"evidence_ids\":[],\"zone\":\"\"}"}}'
printf 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s' "${#body}" "$body"
EOF
chmod 0700 /run/worker-mock
"${AEGIS_TEST_BUSYBOX:-busybox}" nc -l -p 11434 -e /run/worker-mock >/run/worker-mock.log 2>&1 &
mock_pid=$!
printf '{"provider_id":"guest-mock","auto_apply":false}\n' >/run/worker-analyze.json
/usr/bin/curl --silent --max-time 20 -H @/run/worker-auth.header -H 'Content-Type: application/json' --data-binary @/run/worker-analyze.json http://127.0.0.1:18080/api/ai/analyze >/run/worker-result.json &
request_pid=$!
worker_pid=""
for attempt in 1 2 3 4 5; do
    for p in /proc/[0-9]*/cmdline; do
        [ -r "$p" ] || continue
        args=$(tr '\000' ' ' <"$p" 2>/dev/null || true)
        case "$args" in */aegis\ infer-worker*) worker_pid=${p%/cmdline}; worker_pid=${worker_pid##*/}; break;; esac
    done
    [ -z "$worker_pid" ] || break
    sleep 1
done
if [ -z "$worker_pid" ]; then cat /run/worker-controller.log /run/worker-result.json; echo 'FAIL: no isolated worker observed'; exit 1; fi
cat "/proc/$worker_pid/status" >/run/worker-privileges.txt
grep -Eq '^Uid:[[:space:]]+65532[[:space:]]+65532[[:space:]]+65532[[:space:]]+65532$' /run/worker-privileges.txt
grep -Eq '^Gid:[[:space:]]+65532[[:space:]]+65532[[:space:]]+65532[[:space:]]+65532$' /run/worker-privileges.txt
for field in CapEff CapPrm CapAmb; do grep -Eq "^$field:[[:space:]]+0+$" /run/worker-privileges.txt; done
grep -Eq '^NoNewPrivs:[[:space:]]+1$' /run/worker-privileges.txt
grep -E '^(Uid|Gid|CapEff|CapPrm|CapAmb|NoNewPrivs):' /run/worker-privileges.txt
wait "$request_pid"
wait "$mock_pid"
grep -q 'provider abstained; no action proposed' /run/worker-result.json
echo 'PASS: root broker -> UID/GID65532; zero effective/permitted/ambient capabilities; no_new_privs; mock abstention preserved'

# A restored CA is private controller content. Generate a TEST-ONLY authority
# and leaf inside this disposable guest; no fixture private key ships in an image.
tls=/run/worker-tls
mkdir -p "$tls"
chmod 0700 "$tls" "$state"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=AEGIS guest-only provider CA' \
    -keyout "$tls/ca.key" -out "$state/provider-ca-test.pem" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj '/CN=localhost' \
    -keyout "$tls/server.key" -out "$tls/server.csr" >/dev/null 2>&1
printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' >"$tls/extensions"
openssl x509 -req -in "$tls/server.csr" -CA "$state/provider-ca-test.pem" -CAkey "$tls/ca.key" \
    -CAcreateserial -days 1 -out "$tls/server.pem" -extfile "$tls/extensions" >/dev/null 2>&1
chmod 0600 "$state/provider-ca-test.pem"
[ "$(stat -c '%u:%a' "$state")" = '0:700' ]
[ "$(stat -c '%u:%a' "$state/provider-ca-test.pem")" = '0:600' ]
[ "$(busybox su -s /bin/sh aegis-ai -c 'id -u')" = 65532 ]
if busybox su -s /bin/sh aegis-ai -c 'cat /run/controller-check/provider-ca-test.pem' >/dev/null 2>&1; then
    echo 'FAIL: isolated model account can read the private controller CA'; exit 1
fi
/usr/bin/curl --silent --fail -H @/run/worker-auth.header http://127.0.0.1:18080/api/status >"$tls/status.json"
generation=$(sed -n 's/.*"generation":\([0-9][0-9]*\).*/\1/p' "$tls/status.json")
case "$generation" in ''|*[!0-9]*) echo 'FAIL: missing TLS-test generation'; exit 1;; esac
printf '{"expected_generation":%s,"providers":[{"id":"guest-private-ca","kind":"ollama","base_url":"https://localhost:11435","model":"test-only","ca_certificate":"/run/controller-check/provider-ca-test.pem","timeout_seconds":15}]}\n' "$generation" >"$tls/provider.json"
/usr/bin/curl --silent --fail -X PUT -H @/run/worker-auth.header -H 'Content-Type: application/json' \
    --data-binary @"$tls/provider.json" http://127.0.0.1:18080/api/providers >"$tls/provider-result.json"
mkfifo "$tls/request.pipe" "$tls/response.pipe"
# Open both FIFO ends before starting the pair, avoiding an open-order deadlock.
exec 3<>"$tls/request.pipe" 4<>"$tls/response.pipe"
openssl s_server -quiet -naccept 1 -accept 127.0.0.1:11435 -cert "$tls/server.pem" -key "$tls/server.key" \
    <&4 >&3 2>"$tls/server.log" &
tls_pid=$!
/run/worker-mock <&3 >&4 &
tls_handler=$!
exec 3>&- 4>&-
ready=0
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if awk '$2 ~ /:2CAB$/ && $4 == "0A" {found=1} END {exit !found}' /proc/net/tcp; then ready=1; break; fi
    sleep 0.2
done
[ "$ready" = 1 ] || { cat "$tls/server.log"; echo 'FAIL: native TLS fixture did not listen'; exit 1; }
printf '{"provider_id":"guest-private-ca","auto_apply":false}\n' >"$tls/analyze.json"
/usr/bin/curl --silent --max-time 20 -H @/run/worker-auth.header -H 'Content-Type: application/json' \
    --data-binary @"$tls/analyze.json" http://127.0.0.1:18080/api/ai/analyze >"$tls/result.json" &
request_pid=$!
worker_pid=""
for attempt in 1 2 3 4 5; do
    for p in /proc/[0-9]*/cmdline; do
        [ -r "$p" ] || continue
        args=$(tr '\000' ' ' <"$p" 2>/dev/null || true)
        case "$args" in */aegis\ infer-worker*) worker_pid=${p%/cmdline}; worker_pid=${worker_pid##*/}; break;; esac
    done
    [ -z "$worker_pid" ] || break
    sleep 1
done
[ -n "$worker_pid" ] || { cat "$tls/result.json"; echo 'FAIL: no TLS inference worker observed'; exit 1; }
cat "/proc/$worker_pid/status" >"$tls/privileges.txt"
grep -Eq '^Uid:[[:space:]]+65532[[:space:]]+65532[[:space:]]+65532[[:space:]]+65532$' "$tls/privileges.txt"
for field in CapEff CapPrm CapAmb; do grep -Eq "^$field:[[:space:]]+0+$" "$tls/privileges.txt"; done
grep -Eq '^NoNewPrivs:[[:space:]]+1$' "$tls/privileges.txt"
wait "$request_pid"
grep -q 'provider abstained; no action proposed' "$tls/result.json"
wait "$tls_handler"
kill "$tls_pid" 2>/dev/null || true
wait "$tls_pid" || true
tls_pid=""
tls_handler=""
echo 'WORKER PASS: root-private CA remains unreadable to UID65532; bounded CA input enables verified HTTPS and preserves zero-capability abstention'
kill "$web_pid" "$broker_pid"
wait "$web_pid" || true
wait "$broker_pid" || true
trap - EXIT
