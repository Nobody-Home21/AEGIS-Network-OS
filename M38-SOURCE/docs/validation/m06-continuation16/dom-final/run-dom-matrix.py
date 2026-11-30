#!/usr/bin/env python3
"""Run unmodified DOM suites against the exact qualification17 controller."""
import concurrent.futures
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import time

BASE = Path('/workspace/scratch/b970c68c70bb')
REPO = BASE / 'aegis-checkpoint15/aegis-network-os'
ROOT = BASE / 'dom17'
EVIDENCE = REPO / 'docs/validation/m06-continuation16/dom-final'
BINARY = BASE / 'qualification17/bin/aegis'
MANIFEST = BASE / 'qualification17/frozen-inputs.json'
EXPECTED_BINARY = '5b8d4b2f9fa260aaa5370ebd6ede296154dd7b206a0c2982068264a913cc6dd6'
EXPECTED_MANIFEST = '0ecb3b335298aa91eea57058d3e356a17d7b1103692f1faa86028b8f79e53ee9'
SUITES = ['browser-smoke-dom', 'console-m04-dom', 'core-m05-dom', 'security-m06-dom']


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def binding(path):
    data = path.read_bytes()
    s = path.lstat()
    return {'path':str(path),'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest(),
            'mode':stat.S_IMODE(s.st_mode),'mtime_ns':s.st_mtime_ns,'regular_file':stat.S_ISREG(s.st_mode)}


def save(path, value):
    path.write_text(json.dumps(value,indent=2)+'\n')


def verify_inputs():
    binary = binding(BINARY)
    manifest = binding(MANIFEST)
    if binary['sha256'] != EXPECTED_BINARY or not binary['regular_file']:
        raise RuntimeError('production controller identity differs')
    if manifest['sha256'] != EXPECTED_MANIFEST:
        raise RuntimeError('frozen source manifest differs')
    value = json.loads(MANIFEST.read_text())
    if len(value['inputs']) != 345:
        raise RuntimeError('unexpected frozen input count')
    mismatches = []
    for expected in value['inputs']:
        p = REPO / expected['path']
        actual = binding(p)
        if not actual['regular_file'] or any(actual[k] != expected[k] for k in ('bytes','mode','mtime_ns','sha256')):
            mismatches.append(expected['path'])
    if mismatches:
        raise RuntimeError('frozen source mismatch: ' + ', '.join(mismatches))
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location('dom_bound_input_scope', REPO/'scripts/qualify-source.py')
    qualifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(qualifier)
    if {p.relative_to(REPO).as_posix() for p in qualifier.input_paths(REPO)} != {r['path'] for r in value['inputs']}:
        raise RuntimeError('frozen source inventory has added or missing inputs')
    return {'recorded_at':now(),'controller':binary,'frozen_manifest':manifest,
            'frozen_inputs_verified':345,'mismatches':[]}


def run_suite(name):
    folder = ROOT / name
    folder.mkdir()
    report_dir = folder / 'reports'
    report_dir.mkdir()
    temporary = folder / 'tmp'
    temporary.mkdir(mode=0o700)
    env = dict(os.environ, AEGIS_BINARY=str(BINARY), AEGIS_UI_REPORT_DIR=str(report_dir),
               TMPDIR=str(temporary), PYTHONDONTWRITEBYTECODE='1')
    command = [shutil.which('node'),str(REPO/'tests'/f'{name}.cjs')]
    metadata = {'suite':name,'command':command,'cwd':str(REPO),'started_at':now(),
                'environment_overrides':{k:env[k] for k in ('AEGIS_BINARY','AEGIS_UI_REPORT_DIR','TMPDIR','PYTHONDONTWRITEBYTECODE')},
                'port_isolation':'Unmodified suite obtains its own loopback ephemeral port; browser-smoke also uses a separate loopback fixture provider.',
                'state_isolation':'Suite mkdtemp under its own fresh TMPDIR; lab enforcement only.'}
    save(folder/'command.json',metadata)
    start = time.monotonic()
    timeout = False
    with (folder/'stdout.log').open('wb') as stdout, (folder/'stderr.log').open('wb') as stderr:
        proc = subprocess.Popen(command,cwd=REPO,env=env,stdout=stdout,stderr=stderr,start_new_session=True)
        try:
            code = proc.wait(timeout=240)
        except subprocess.TimeoutExpired:
            timeout = True
            os.killpg(proc.pid,signal.SIGTERM)
            try:
                code = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid,signal.SIGKILL)
                code = proc.wait()
    reports = sorted(report_dir.glob('*.json'))
    success_name = 'results.json' if name == 'security-m06-dom' else 'dom-results.json'
    success_path = report_dir/success_name
    success = json.loads(success_path.read_text()) if success_path.exists() else None
    checks = [] if success is None else success.get('checks',success.get('results',[]))
    errors = [] if success is None else success.get('errors',[])
    pass_checks = [x for x in checks if x.get('result')=='PASS']
    scopes = {}
    for item in checks:
        scope = item.get('scope','suite_documented_scope')
        scopes[scope] = scopes.get(scope,0)+1
    passed = (code == 0 and not timeout and success is not None and len(checks)>0
              and len(pass_checks)==len(checks) and not errors and not success.get('failure')
              and success.get('binary_sha256')==EXPECTED_BINARY)
    result = {'suite':name,'result':'PASS' if passed else 'FAIL','exit_code':code,'timed_out':timeout,
              'started_at':metadata['started_at'],'finished_at':now(),'seconds':round(time.monotonic()-start,3),
              'passed_checks':len(pass_checks),'reported_checks':len(checks),'scope_counts':scopes,
              'javascript_errors':errors,'report_failure':None if success is None else success.get('failure'),
              'successful_report_present':success is not None,
              'report_binary_sha256':None if success is None else success.get('binary_sha256'),
              'reports':[binding(p) for p in reports],
              'stdout':binding(folder/'stdout.log'),'stderr':binding(folder/'stderr.log')}
    save(folder/'RUN-RESULT.json',result)
    dest=EVIDENCE/name
    dest.mkdir()
    for p in folder.iterdir():
        if p.is_file():
            shutil.copy2(p,dest/p.name)
    shutil.copytree(report_dir,dest/'reports')
    print(json.dumps({k:result[k] for k in ('suite','result','exit_code','passed_checks','seconds')}),flush=True)
    return result


def main():
    if EVIDENCE.exists():
        raise RuntimeError('refusing to overwrite existing DOM evidence')
    EVIDENCE.mkdir()
    before=verify_inputs()
    save(ROOT/'INPUTS-BEFORE.json',before)
    save(EVIDENCE/'INPUTS-BEFORE.json',before)
    shutil.copy2(MANIFEST,EVIDENCE/'frozen-inputs.json')
    shutil.copy2(BASE/'qualification17/controller.json',EVIDENCE/'controller-at-dom-start.json')
    shutil.copy2(Path(__file__),EVIDENCE/'run-dom-matrix.py')
    node_version=subprocess.run(['node','--version'],cwd=REPO,check=True,capture_output=True,text=True).stdout.strip()
    jsdom_version=subprocess.run(['node','-p',"require('jsdom/package.json').version"],cwd=REPO,check=True,capture_output=True,text=True).stdout.strip()
    if jsdom_version!='31.0.1':
        raise RuntimeError('unexpected jsdom dependency')
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results=list(pool.map(run_suite,SUITES))
    after=verify_inputs()
    save(ROOT/'INPUTS-AFTER.json',after)
    save(EVIDENCE/'INPUTS-AFTER.json',after)
    passed=all(r['result']=='PASS' for r in results)
    result={'schema_version':1,'result':'PASS' if passed else 'FAIL','completed_at':now(),
            'controller_sha256':EXPECTED_BINARY,'frozen_manifest_sha256':EXPECTED_MANIFEST,
            'frozen_inputs_unchanged':345,'controller_unchanged':before['controller']==after['controller'],
            'node_version':node_version,'jsdom_version':jsdom_version,'parallel_suites':4,
            'suites':results,'passed_checks_total':sum(x['passed_checks'] for x in results),
            'failed_suites':sum(x['result']!='PASS' for x in results),
            'scope':'Unmodified qualification17-frozen DOM suites against the exact production controller; embedded UI, actual lab HTTP API and explicitly identified fixtures.',
            'limitations':['No rendered pixels or responsive geometry','No actual browser CSP enforcement',
                           'Native dialog methods use shims','Injected native-status cases test rendering only',
                           'No native networking, appliance boot, installation or persistence qualification',
                           'Rust source test matrix is independently recorded in qualification17'],
            'private_state_retained_only_in_scratch':True}
    save(ROOT/'RESULTS.json',result)
    save(EVIDENCE/'RESULTS.json',result)
    evidence_files=[binding(p) for p in sorted(EVIDENCE.rglob('*')) if p.is_file()]
    save(EVIDENCE/'EVIDENCE-MANIFEST.json',{'files':evidence_files,'file_count':len(evidence_files)})
    print(json.dumps({'result':result['result'],'passed_checks_total':result['passed_checks_total'],'failed_suites':result['failed_suites'],'controller_unchanged':result['controller_unchanged']}),flush=True)
    raise SystemExit(0 if passed else 1)


if __name__=='__main__':
    main()
