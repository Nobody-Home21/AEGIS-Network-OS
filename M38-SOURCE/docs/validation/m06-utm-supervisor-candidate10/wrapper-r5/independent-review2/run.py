#!/usr/bin/env python3
"""Independent inert review of the exact R5 diagnostic wrapper; no appliance actions."""
import hashlib
import json
import pathlib
import re
import subprocess
import sys
from datetime import datetime, timezone

BASE = pathlib.Path('/workspace/scratch/3f2eeb6a9ba3')
REPO = BASE / 'aegis-work/aegis-network-os'
OUT = pathlib.Path('/tmp/aegis-supervisor-r5-independent2')
WRAPPER = REPO / 'appliance/validation/utm-supervisor-selftest.sh'
OLD = REPO / 'docs/validation/m06-native-case-coverage/supervisor-image10-run1-failed/utm-supervisor.sh'
BB = BASE / 'aegis-tools/debian-root/usr/bin/busybox'
EXPECTED = 'd2223c1518714f24bdacaa5035a9660d4cfddb0f9badf865c69e4ff9e2493cc5'

def sha(x): return hashlib.sha256(x).hexdigest()
def record(path):
    data = path.read_bytes()
    return {'path': str(path), 'bytes': len(data), 'sha256': sha(data)}

wrapper = WRAPPER.read_text()
assert sha(WRAPPER.read_bytes()) == EXPECTED
old = OLD.read_text()
original_invocation = old.strip().splitlines()[-1].removeprefix('exec ')
prefix = old[:old.rfind('exec ')].rstrip()
assert wrapper[:wrapper.index('# AEGIS_SUPERVISOR_DIAGNOSTICS_BEGIN')].rstrip() == prefix
assert wrapper.count(original_invocation) == 1
assert f'if {original_invocation}; then\n    exit 0\nelse\n    native_result=$?\nfi\nfailure_details || true\nexit "$native_result"\n' in wrapper
helpers = wrapper.split('# AEGIS_SUPERVISOR_DIAGNOSTICS_BEGIN\n', 1)[1].split('# AEGIS_SUPERVISOR_DIAGNOSTICS_END', 1)[0]
metadata = wrapper.split('"$bb" timeout 5 "$bb" awk -v kind="$kind" \'', 1)[1].split("\n    '\n}", 1)[0]
logs = wrapper.split('"$bb" tail -c 4096 "$source" | "$bb" tr ', 1)[1].split('"$bb" awk \'', 1)[1].split("\n    '\n}", 1)[0]
assert 'head -c 262145' in helpers and '"$bb" tr' in helpers
assert 'private.?key' in logs
(OUT / 'metadata.awk').write_text(metadata)
(OUT / 'logs.awk').write_text(logs)
(OUT / 'wrapper.sh').write_bytes(WRAPPER.read_bytes())

sentinel = 'INERT_PRIVATE_VALUE_DO_NOT_EXPORT_7B2E'
state = {'generation': 9, 'frozen': False, 'policy': {'revision': 11, 'utm': {'enabled': True}}, 'pending_policy': None}
def packed(v): return json.dumps(v, separators=(',', ':'))
def audit(event='commit', operation='policy_confirm', sequence=5):
    return {'record': {'sequence': sequence, 'timestamp': 1795611000, 'previous_hash': '0'*64, 'event': event, 'details': {'operation': operation, 'generation': 9}}, 'hash': 'a'*64}
cases = []
def add(name, kind, data, accept, require=(), forbid=(sentinel,)):
    cases.append({'name': name, 'kind': kind, 'data': data, 'accept': accept, 'require': list(require), 'forbid': list(forbid)})

foreign = dict(state)
foreign['opaque'] = {'generation': 234, 'policy': {'revision': 999, 'utm': {'enabled': False}}, 'frozen': True, 'pending_policy': {'deadline': 111}, 'password': sentinel, 'pem': '-----BEGIN PRIVATE KEY-----\n'+sentinel+'\n-----END PRIVATE KEY-----'}
add('nested-lookalikes-never-project', 'state', packed(foreign), True, ['R.generation=9\n', 'R.policy.revision=11\n'], [sentinel, '=234', '=999', '=111'])
arr = dict(state); arr['other'] = [foreign, foreign]
add('array-lookalikes-never-project', 'state', packed(arr), True, ['R.generation=9\n'], [sentinel, '=234', '=999'])
unknown = dict(state); unknown['opaque'] = '\\u0000\\"}\n'+sentinel
add('escaped-value-never-becomes-path', 'state', packed(unknown), True, ['pending_policy=null'], [sentinel])
add('valid-crlf-pretty-state', 'state', json.dumps(state, indent=2).replace('\n', '\r\n'), True, ['R.policy.utm.enabled=true'])
add('invalid-after-complete-state-buffered', 'state', packed(state)+' {}', False, forbid=[sentinel, 'DIAG_STATE R.'])
add('truncated-after-eligible-state-buffered', 'state', packed(state)[:-1], False, forbid=['DIAG_STATE R.'])
add('required-generation-negative', 'state', packed({**state, 'generation': -1}), False, forbid=['DIAG_STATE R.'])
add('required-generation-exponent', 'state', packed(state).replace('"generation":9', '"generation":9e0'), False, forbid=['DIAG_STATE R.'])
add('required-revision-as-string', 'state', packed({**state, 'policy': {'revision': '11', 'utm': {'enabled': True}}}), False, forbid=['DIAG_STATE R.'])
add('pending-object-without-deadline', 'state', packed({**state, 'pending_policy': {'id': sentinel}}), False, forbid=[sentinel, 'DIAG_STATE R.'])
add('same-key-different-object-safe', 'state', packed({**state, 'irrelevant': {'generation': 1}}), True, ['R.generation=9\n'], ['R.generation=1\n'])
add('array-instead-required-policy', 'state', packed({**state, 'policy': [state['policy']]}), False, forbid=['DIAG_STATE R.'])
add('audit-unknown-event-no-output', 'audit', packed(audit('unselected_event'))+'\n', True, forbid=['DIAG_AUDIT'])
record1 = audit(); record1['record']['details']['operation'] = sentinel
record1['record']['details']['reason'] = sentinel
add('audit-unapproved-operation-omitted', 'audit', packed(record1)+'\n', True, ['event=commit operation= generation=9'], [sentinel])
record2 = audit(); record2['record']['details']['details'] = {'operation': 'policy_stage', 'generation': 999, 'token': sentinel}
add('audit-nested-stage-does-not-shadow', 'audit', packed(record2)+'\n', True, ['operation=policy_confirm generation=9'], [sentinel, '=999'])
add('audit-late-malformed-line-buffers-all', 'audit', packed(audit())+'\n'+packed(audit(sequence=6))+'\n{', False, forbid=['DIAG_AUDIT'])
add('audit-missing-sequence-refused', 'audit', packed(audit()).replace('"sequence":5,','')+'\n', False, forbid=['DIAG_AUDIT'])
add('audit-selected-bound-refused', 'audit', ''.join(packed(audit(sequence=i))+'\n' for i in range(257)), False, forbid=['DIAG_AUDIT'])
add('audit-max-selected-bound', 'audit', ''.join(packed(audit(sequence=i))+'\n' for i in range(256)), True, ['sequence=255 '])
add('audit-root-array-refused', 'audit', packed([audit()])+'\n', False, forbid=['DIAG_AUDIT'])
add('audit-colon-path-key-refused', 'audit', packed(audit()).replace('"generation":9','"generation":9,"a:b":"'+sentinel+'"')+'\n', False, forbid=[sentinel, 'DIAG_AUDIT'])
add('state-duplicate-parent-refused', 'state', packed(state)[:-1]+',"policy":{"revision":88,"utm":{"enabled":true}}}', False, forbid=['DIAG_STATE R.'])
add('state-nul-byte-refused', 'state', packed(state)+'\x00', False, forbid=['DIAG_STATE R.'])

add('state-nul-inside-ignored-string-refused', 'state', packed({**state, 'unused': sentinel}).replace(sentinel, sentinel+'\x00'), False, forbid=[sentinel, 'DIAG_STATE R.'])
add('bounded-head-oversize-sentinel-refused', 'state', packed(state)+' '*(262145-len(packed(state))), False, forbid=['DIAG_STATE R.'])
results = []
host_box = OUT/'host-box'
host_box.write_text('#!/bin/sh\nexec "$@"\n'); host_box.chmod(0o700)
for function in ('json_fields','safe_log'):
    command = 'json_fields "$2" "$3"' if function=='json_fields' else 'safe_log "$2"'
    (OUT/(function+'.sh')).write_text('#!/bin/sh\nset -eu\n'+helpers+'\nbb=$1\n'+command+'\n')
commands = {'host': (['/bin/sh'],host_box), 'shipped_busybox': ([str(BB),'sh'],BB)}
for runtime, (shell, box) in commands.items():
    for case in cases:
        case_path=OUT/(case['name']+'.input'); case_path.write_bytes(case['data'].encode())
        completed = subprocess.run(shell+[str(OUT/'json_fields.sh'),str(box),case['kind'],str(case_path)], capture_output=True, timeout=8)
        text = completed.stdout.decode('utf-8', 'replace')
        ok = (completed.returncode == 0) == case['accept'] and all(v in text for v in case['require']) and all(v not in text for v in case['forbid'])
        if not case['accept']: ok = ok and 'DIAG_JSON_REJECTED' in text
        result = {'runtime': runtime, 'case': case['name'], 'pass': ok, 'exit': completed.returncode, 'input_sha256': sha(case['data'].encode()), 'stdout_bytes': len(completed.stdout), 'stdout_sha256': sha(completed.stdout), 'stderr_bytes': len(completed.stderr), 'stderr_sha256': sha(completed.stderr)}
        results.append(result)
        if not ok:
            (OUT/(runtime+'-'+case['name']+'.stdout')).write_bytes(completed.stdout)
            (OUT/(runtime+'-'+case['name']+'.stderr')).write_bytes(completed.stderr)

log_data = '\n'.join([
    'Error: service process exited with status 1',
    '2026/11/25 12:00:00| FATAL: guarded parser rejection',
    'Error: PaSsPhRaSe '+sentinel,
    'WARNING: Authorization '+sentinel,
    'Error: '+('f'*64),
    'Error: '+('A'*44)+'abcd',
    'Error: '+sentinel+'\x07',
    'Error: '+sentinel+'\x00 password',
    'Error: PrivateKey = '+('Z'*43)+'=',
    '-----BEGIN CERTIFICATE-----',
    'Error: '+sentinel,
    '-----END CERTIFICATE-----',
    'ordinary request path '+sentinel,
    'AEGIS healthy',
])+'\n'
for runtime, (shell, box) in commands.items():
    log_path=OUT/'log-input.txt'; log_path.write_bytes(log_data.encode())
    proc = subprocess.run(shell+[str(OUT/'safe_log.sh'),str(box),str(log_path)], capture_output=True, timeout=8)
    output = proc.stdout.decode()
    ok = proc.returncode == 0 and sentinel not in output and 'f'*64 not in output and 'A'*44 not in output and 'Z'*43 not in output and 'service process exited with status 1' in output and 'guarded parser rejection' in output and 'AEGIS healthy' in output
    results.append({'runtime': runtime, 'case': 'independent-log-label-opaque-control-pem-refusal', 'pass': ok, 'exit': proc.returncode, 'stdout_bytes': len(proc.stdout), 'stdout_sha256': sha(proc.stdout)})

# Inert dispatch uses the exact post-helper shell text and a private executable
# that only writes received argv and exits a supplied code. All appliance PID
# reads and diagnostics are replaced by explicit test-only functions.
tail = wrapper.split('# AEGIS_SUPERVISOR_DIAGNOSTICS_END\n', 1)[1]
inert = OUT/'inert'; inert.mkdir(exist_ok=True)
native = inert/'native-utm'
native.write_text('#!/bin/sh\nprintf \'%s\\n\' "$@" >"$CASE_ARGV"\nexit "$CASE_RESULT"\n')
native.chmod(0o700)
for runtime, shell in {'host': ['/bin/sh'], 'shipped_busybox': [str(BB), 'sh']}.items():
    for code in (0, 101):
        for diag_code in (0, 7):
            tag=f'{runtime}-{code}-{diag_code}'
            preface = '''#!/bin/sh
set -eu
fixture=$1
pid_value() { printf '%s\n' "$1" >>"$CASE_PIDS"; printf '123\n'; }
failure_details() { printf 'diagnostics\n' >>"$CASE_DIAG"; return "$CASE_DIAG_RESULT"; }
'''
            file=OUT/(tag+'.sh'); file.write_text(preface+tail)
            env={'PATH':'/usr/bin:/bin','CASE_ARGV':str(OUT/(tag+'.argv')),'CASE_PIDS':str(OUT/(tag+'.pids')),'CASE_DIAG':str(OUT/(tag+'.diag')),'CASE_RESULT':str(code),'CASE_DIAG_RESULT':str(diag_code)}
            proc=subprocess.run(shell+[str(file),str(inert)],env=env,capture_output=True,timeout=5)
            argv=pathlib.Path(env['CASE_ARGV']).read_text().splitlines()
            pids=pathlib.Path(env['CASE_PIDS']).read_text().splitlines()
            diag=pathlib.Path(env['CASE_DIAG']).exists()
            ok=proc.returncode==code and argv==['guest_utm_product_supervisor_gate','--exact','--ignored','--nocapture','--test-threads=1'] and pids==['/run/aegis/controller.pid','/run/aegis/controller-supervisor.pid','/run/aegis/web.pid','/run/aegis/controller-ready'] and diag==(code!=0)
            results.append({'runtime':runtime,'case':f'exact-dispatch-native-{code}-diagnostics-{diag_code}','pass':ok,'exit':proc.returncode,'argv':argv,'pid_read_count':len(pids),'diagnostics_called':diag})

before=sha(WRAPPER.read_bytes())
assert before==EXPECTED
(OUT/'CASES.json').write_text(json.dumps({'metadata':cases,'log_input':log_data},indent=2)+'\n')
receipt={'schema':1,'recorded_at':datetime.now(timezone.utc).isoformat(),'scope':'Independent inert parser, disclosure, and shell dispatch checks only. No appliance service, native engine, RPC, guest, network or mount action was performed.','wrapper':record(WRAPPER),'original_wrapper':record(OLD),'busybox':record(BB),'guards_exports_original_argv_unchanged':True,'actual_complete_functions_executed':True,'audit_format_review':'src/storage.rs Audit::append and Runtime::commit contain the projected fields. This diagnostic validates bounded JSON shape and selects public fields; it does not verify the audit cryptographic chain.','results':results,'counts':{'pass':sum(x['pass'] for x in results),'fail':sum(not x['pass'] for x in results),'total':len(results)},'wrapper_unchanged_after':before,'inputs':[record(OUT/x) for x in ('metadata.awk','logs.awk','wrapper.sh','CASES.json','run.py')]}
(OUT/'RESULTS.json').write_text(json.dumps(receipt,indent=2)+'\n')
print(json.dumps({'counts':receipt['counts'],'failed':[(x['runtime'],x['case'],x['exit']) for x in results if not x['pass']],'receipt':record(OUT/'RESULTS.json')}))
sys.exit(0 if receipt['counts']['fail']==0 else 1)
