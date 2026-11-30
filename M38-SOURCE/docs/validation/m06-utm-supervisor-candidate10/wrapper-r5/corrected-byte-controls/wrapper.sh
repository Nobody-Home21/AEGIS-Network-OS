#!/bin/sh
# Dedicated ephemeral VM only; the runner supplies two isolated guest NICs.
set -eu
fixture=/run/aegis-native-fixture
[ "$(id -u)" = 0 ]
[ "$(cat /etc/aegis/appliance)" = AEGIS-DEDICATED-APPLIANCE ]
grep -qw aegis.ephemeral=1 /proc/cmdline
[ -x "$fixture/native-utm" ]
[ -f "$fixture/signatures/daily.cvd" ]
[ -d /dev/shm ] && [ ! -L /dev/shm ]
[ "$(stat -c '%u:%g:%a' /dev/shm)" = 0:0:1777 ]
awk '$2 == "/dev/shm" && $3 == "tmpfs" {
  split($4, options, ","); for (key in options) present[options[key]] = 1
  if (present["rw"] && present["nosuid"] && present["nodev"] && present["noexec"]) valid = 1
} END { exit !valid }' /proc/mounts
printf '%s\n' 'PASS OS-owned /dev/shm tmpfs: root:root1777, rw,nosuid,nodev,noexec'
export AEGIS_NATIVE_GUEST=1
export AEGIS_UTM_PRODUCT_GATE=1
export AEGIS_UTM_SIGNATURES="$fixture/signatures"

# AEGIS_SUPERVISOR_DIAGNOSTICS_BEGIN
# These helpers run only after the unchanged native case has failed. Metadata
# projection accepts bounded canonical JSON and emits only named public fields;
# it never prints request bodies, arbitrary strings, full state or full audit.
bb=/bin/busybox
json_fields() {
    kind=$1
    source=$2
    [ -f "$source" ] && [ ! -L "$source" ] || return 1
    bytes=$(wc -c <"$source") || return 1
    [ "$bytes" -le 262144 ] || { printf 'DIAG_JSON_REJECTED kind=%s reason=oversized\n' "$kind"; return 1; }
    # BusyBox awk treats NUL as a string terminator. Normalize it to a forbidden
    # control byte in the same bounded stream consumed by the parser. The extra
    # sentinel byte makes growth beyond the limit a refusal, not truncation.
    "$bb" head -c 262145 "$source" | "$bb" tr '\000' '\001' | "$bb" timeout 5 "$bb" awk -v kind="$kind" '
    function ws() { while (substr(s,p,1) ~ /^[ \t\r\n]$/) p++ }
    function string(    c,e,h) {
        if (substr(s,p++,1) != "\"") { bad=1; return }
        token=""
        while (p <= length(s)) {
            c=substr(s,p++,1)
            if (c == "\"") return
            if (c ~ /[[:cntrl:]]/) { bad=1; return }
            if (c == "\\") {
                e=substr(s,p++,1)
                if (e == "u") {
                    h=substr(s,p,4)
                    if (length(h)!=4 || h !~ /^[0-9a-fA-F]+$/) { bad=1; return }
                    token=token "\\u" h; p+=4
                } else if (e ~ /^[\"\\\/bfnrt]$/) token=token "\\" e
                else { bad=1; return }
            } else token=token c
        }
        bad=1
    }
    function field(path,type,v) {
        if (kind == "audit") {
            if (path == "R.hash" || path == "R.record.previous_hash") {
                if (type!="string" || length(v)!=64 || v !~ /^[0-9a-f]+$/) bad=1
                if (path=="R.hash") ahash=1; else previous=1
            } else if (path == "R.record.event") {
                if (type!="string" || v !~ /^[a-z0-9_]+$/ || length(v)>64) bad=1
                event=v
            } else if (path == "R.record.sequence" || path == "R.record.timestamp") {
                if (type!="number" || v !~ /^[0-9]+$/ || length(v)>20) bad=1
                if (path=="R.record.sequence") seq=v; else timestamp=v
            } else if (path == "R.record.details.operation" && type=="string" && v ~ /^(policy_stage|policy_confirm|expiration_or_policy_rollback|evidence_ingest)$/) operation=v
            else if (path == "R.record.details.generation" && type=="number" && v ~ /^[0-9]+$/ && length(v)<=20) generation=v
        } else if (kind == "state") {
            if ((path=="R.generation" || path=="R.policy.revision" || path=="R.pending_policy.deadline") && type=="number" && v ~ /^[0-9]+$/ && length(v)<=20) { state_fields[path]=1; projected=projected "DIAG_STATE " path "=" v "\n" }
            else if ((path=="R.frozen" || path=="R.policy.utm.enabled") && type=="bool") { state_fields[path]=1; projected=projected "DIAG_STATE " path "=" v "\n" }
            else if (path=="R.pending_policy" && (type=="object" || type=="null")) { state_pending=type; projected=projected "DIAG_STATE pending_policy=" type "\n" }
        } else bad=1
    }
    function value(path,depth,    c,k,v,i,child) {
        if (bad || depth>48 || ++tokens>32768) { bad=1; return }
        ws(); c=substr(s,p,1)
        if (c == "{") {
            p++; ws()
            if (substr(s,p,1)=="}") { p++; field(path,"object",""); return }
            while (!bad) {
                string(); k=token
                # Canonical product keys are plain ASCII. Reject escaped or
                # path-like aliases instead of accepting ambiguous projection.
                if (bad || k !~ /^[A-Za-z0-9_-]+$/ || seen[path SUBSEP k]++) { bad=1; return }
                ws(); if (substr(s,p++,1)!=":") { bad=1; return }
                value(path "." k,depth+1); ws(); c=substr(s,p++,1)
                if (c=="}") { field(path,"object",""); return }
                if (c!=",") { bad=1; return }
                ws()
            }
        } else if (c == "[") {
            p++; ws(); i=0
            if (substr(s,p,1)=="]") { p++; field(path,"array",""); return }
            while (!bad) {
                value(path "[" i++ "]",depth+1); ws(); c=substr(s,p++,1)
                if (c=="]") { field(path,"array",""); return }
                if (c!=",") { bad=1; return }
            }
        } else if (c == "\"") { string(); field(path,"string",token) }
        else if (substr(s,p,4)=="true") { p+=4; field(path,"bool","true") }
        else if (substr(s,p,5)=="false") { p+=5; field(path,"bool","false") }
        else if (substr(s,p,4)=="null") { p+=4; field(path,"null","") }
        else {
            v=""
            while (substr(s,p,1) ~ /^[0-9eE+.-]$/) v=v substr(s,p++,1)
            if (v !~ /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$/) { bad=1; return }
            field(path,"number",v)
        }
    }
    function parse(    k) {
        for (k in seen) delete seen[k]
        p=1; tokens=0; ahash=previous=0; event=seq=timestamp=operation=generation=""
        ws(); if (substr(s,p,1)!="{") { bad=1; return }
        value("R",0); ws(); if (p<=length(s)) bad=1
        if (kind=="audit") {
            if (!ahash || !previous || event=="" || seq=="" || timestamp=="") bad=1
            if (event ~ /^(prepare|commit|policy_enforcement_ready|utm_ca_import_requested|apply_rejected|enforcement_recovery_failed)$/) {
                if (++selected>256) { bad=1; return }
                projected=projected "DIAG_AUDIT sequence=" seq " timestamp=" timestamp " event=" event " operation=" operation " generation=" generation "\n"
            }
        }
    }
    { total+=length($0)+1; if (total>262144 || NR>4096) bad=1
      if (kind=="audit") { if (length($0)>65536 || $0=="") bad=1; s=$0; if (!bad) parse() }
      else s=s $0 "\n"
    }
    END {
        if (kind!="audit" && !bad) parse()
        if (kind=="state" && (!state_fields["R.generation"] || !state_fields["R.policy.revision"] || !state_fields["R.frozen"] || !state_fields["R.policy.utm.enabled"] || state_pending=="" || (state_pending=="object" && !state_fields["R.pending_policy.deadline"]))) bad=1
        if (bad || NR==0) { print "DIAG_JSON_REJECTED malformed_or_ambiguous_input"; exit 2 }
        printf "%s",projected
    }'
}

safe_log() {
    source=$1
    [ -f "$source" ] && [ ! -L "$source" ] || return 0
    printf 'DIAG_LOG path=%s tail_limit=4096\n' "$source"
    # Only native diagnostic/error/time-prefixed records are eligible. PEM
    # blocks, credential labels, long opaque tokens and control bytes are never
    # exported. Suppression is explicit; these are filtered observations.
    # Preserve a NUL as a control byte that awk can see, rather than allowing
    # BusyBox to truncate the record before a later sensitive label.
    "$bb" tail -c 4096 "$source" | "$bb" tr '\000' '\001' | "$bb" awk '
        function opaque(text,    i,run) {
            run=0
            for (i=1; i<=length(text); i++) {
                if (substr(text,i,1) ~ /^[A-Za-z0-9+\/=]$/) run++; else run=0
                if (run>=48) return 1
            }
            return 0
        }
        /-----BEGIN / { pem=1; suppressed++; next }
        /-----END / { pem=0; suppressed++; next }
        pem { suppressed++; next }
        {
            line=$0; gsub(/\t/," ",line); lower=tolower(line)
            if (length(line)>512 || line ~ /[[:cntrl:]]/ || lower ~ /(password|passphrase|authorization|bearer|token|secret|private.?key)/ || opaque(line)) { suppressed++; next }
            if (line ~ /^(Error:|Caused by:|WARNING:|ERROR:|FATAL:|thread |note:|Owned |AEGIS |[A-Z][a-z][a-z] [A-Z][a-z][a-z] |[0-9][0-9][0-9][0-9][-\/]|[0-9]+:[CMSX] |[ ]*\[[ ]*[0-9]+\.[0-9]+\])/) print line
            else suppressed++
        }
        END { printf "DIAG_LOG_SUPPRESSED lines=%d\n",suppressed }
    '
}

pid_value() {
    [ -f "$1" ] && [ ! -L "$1" ] || return 1
    [ "$(wc -c <"$1")" -le 32 ] || return 1
    value=$(cat "$1")
    case "$value" in ''|*[!0-9]*) return 1 ;; esac
    [ "${#value}" -le 10 ] && [ "$value" -gt 0 ] || return 1
    printf '%s\n' "$value"
}

failure_details() (
    set +e
    printf 'AEGIS_SUPERVISOR_FAILURE_DIAGNOSTICS_BEGIN native_exit=%s\n' "$native_result"
    printf 'DIAG_INITIAL_PIDS controller=%s supervisor=%s web=%s ready=%s\n' "$initial_controller" "$initial_supervisor" "$initial_web" "$initial_ready"
    for name in controller controller-supervisor web network-monitor; do
        file=/run/aegis/$name.pid
        pid=$(pid_value "$file")
        if [ -z "$pid" ]; then printf 'DIAG_PID role=%s unavailable\n' "$name"; continue; fi
        printf 'DIAG_PID role=%s pid=%s\n' "$name" "$pid"
        if [ -r "/proc/$pid/status" ]; then
            "$bb" awk '/^(State|PPid|Uid|Gid|Threads|VmRSS|NoNewPrivs):/ {
                if (length($0)<=160 && $0 !~ /[^A-Za-z0-9_(): \t]/) print "DIAG_PROCESS " $0
            }' "/proc/$pid/status"
        fi
        executable=$(readlink "/proc/$pid/exe" 2>/dev/null)
        case "$executable" in /usr/bin/aegis|/bin/busybox|/usr/bin/busybox) printf 'DIAG_EXE %s\n' "$executable" ;; *) printf 'DIAG_EXE unavailable_or_unrecognized\n' ;; esac
    done
    ready=$(pid_value /run/aegis/controller-ready)
    printf 'DIAG_READY pid=%s\n' "${ready:-unavailable}"
    controller_pid=$(pid_value /run/aegis/controller.pid)
    if [ -n "$controller_pid" ]; then
        "$bb" timeout 5 /usr/bin/aegis actuator-ready --socket /run/aegis-control/control.sock --expected-pid "$controller_pid" >/dev/null 2>&1
        printf 'DIAG_EXACT_PID_READINESS exit=%s\n' "$?"
    fi
    for file in /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv6/conf/all/forwarding; do
        value=$(cat "$file" 2>/dev/null)
        case "$value" in 0|1) printf 'DIAG_FORWARDING path=%s value=%s\n' "$file" "$value" ;; *) printf 'DIAG_FORWARDING unavailable\n' ;; esac
    done
    for table in aegis_boot aegis_controller_guard; do
        "$bb" timeout 5 /usr/sbin/nft list table inet "$table" >/dev/null 2>&1
        printf 'DIAG_GUARD table=%s observation_exit=%s\n' "$table" "$?"
    done
    for name in state.json pending-state.json; do
        printf 'DIAG_STATE_FILE name=%s\n' "$name"
        json_fields state "/var/lib/aegis/controller/$name" || printf 'DIAG_STATE_UNAVAILABLE_OR_REJECTED\n'
    done
    for name in audit.previous.jsonl audit.jsonl; do
        printf 'DIAG_AUDIT_FILE name=%s\n' "$name"
        json_fields audit "/var/lib/aegis/controller/$name" || printf 'DIAG_AUDIT_UNAVAILABLE_OR_REJECTED\n'
    done
    for file in /var/log/aegis.previous.log /var/log/aegis.log \
        /var/log/aegis-web.previous.log /var/log/aegis-web.log \
        /var/log/aegis-network.previous.log /var/log/aegis-network.log \
        /var/log/aegis-network-operation.previous.log /var/log/aegis-network-operation.log \
        /var/log/aegis-health.log /var/log/aegis-lifecycle.log \
        /run/aegis-utm/clamd/clamd.log /run/aegis-utm/clamd/freshclam.log \
        /run/aegis-utm/proxy/cache.log; do safe_log "$file"; done
    printf 'AEGIS_SUPERVISOR_FAILURE_DIAGNOSTICS_END original_native_exit=%s\n' "$native_result"
)
# AEGIS_SUPERVISOR_DIAGNOSTICS_END

# Numeric file observations only: no additional RPC or service work before the
# original native invocation. These distinguish a replacement peer on failure.
initial_controller=$(pid_value /run/aegis/controller.pid || printf unavailable)
initial_supervisor=$(pid_value /run/aegis/controller-supervisor.pid || printf unavailable)
initial_web=$(pid_value /run/aegis/web.pid || printf unavailable)
initial_ready=$(pid_value /run/aegis/controller-ready || printf unavailable)
if "$fixture/native-utm" guest_utm_product_supervisor_gate --exact --ignored --nocapture --test-threads=1; then
    exit 0
else
    native_result=$?
fi
failure_details || true
exit "$native_result"
