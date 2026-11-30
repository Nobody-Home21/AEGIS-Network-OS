#!/usr/bin/env python3
import concurrent.futures,hashlib,json,subprocess,sys,time
from pathlib import Path
base=Path('/workspace/scratch/b970c68c70bb');repo=base/'aegis-checkpoint15/aegis-network-os';source=base/'qualification17'
expected_controller='5b8d4b2f9fa260aaa5370ebd6ede296154dd7b206a0c2982068264a913cc6dd6'
expected_test='fc4ff3906d625c226ba9b795601786d162bccfa2123a74281281f1bc7147321f'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
print('Waiting for the completed, unchanged-controller qualification17 gate.',flush=True)
limit=time.monotonic()+3600
while time.monotonic()<limit:
 try:
  result=json.loads((source/'source-results.json').read_text())
  binding=json.loads((source/'controller.json').read_text())
 except (FileNotFoundError,json.JSONDecodeError):
  time.sleep(10);continue
 if result['result']=='FAIL':raise RuntimeError('Qualification17 failed; image/media build is blocked.')
 if result['result']=='PASS' and binding.get('source_matrix_complete') is True and binding.get('source_results_sha256')==sha(source/'source-results.json'):
  break
 time.sleep(10)
else:raise RuntimeError('Bounded wait expired before complete qualification17.')
previous={r['path']:r for r in json.loads((base/'qualification16/frozen-inputs.json').read_text())['inputs']}
current={r['path']:r for r in json.loads((source/'frozen-inputs.json').read_text())['inputs']}
assert set(previous)==set(current)
changed=[n for n in previous if any(previous[n][k]!=current[n][k] for k in ['bytes','mode','sha256'])]
assert changed==['tests/browser-smoke-dom.cjs'],changed
assert current[changed[0]]['sha256']==expected_test
assert binding['controller']['sha256']==expected_controller
manifest=sha(source/'frozen-inputs.json')
print(json.dumps({'source_gate':'PASS','source_manifest_sha256':manifest,'controller_sha256':expected_controller,'only_source_change':changed}),flush=True)
def run(label,command):
 start=time.monotonic();log=base/'runtime'/(label+'.log')
 print(json.dumps({'stage':label,'state':'running'}),flush=True)
 with log.open('xb') as out:
  r=subprocess.run([str(x) for x in command],cwd=repo,stdout=out,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL)
 receipt={'stage':label,'exit_code':r.returncode,'seconds':round(time.monotonic()-start,3),'log':str(log),'log_sha256':sha(log)}
 print(json.dumps(receipt),flush=True)
 return receipt
builder=[sys.executable,'-B',repo/'appliance/validation/derive-engineering-continuation.py','--source-dir',source,'--source-manifest-sha256',manifest,'--controller-sha256',expected_controller,'--baseline-iso',base/'recovered/aegis-0.6-engineering-candidate10.iso','--tool-root',base/'runtime/tools','--output',base/'engineering12']
def build_image():
 a=run('engineering12-derive-check',builder+['--check-only'])
 if a['exit_code']:return [a]
 return [a,run('engineering12-derive',builder+['--execute'])]
media=[sys.executable,'-B',base/'runtime/prepare-native-continuation.py','--repo',repo,'--source-dir',source,'--source-manifest-sha256',manifest,'--controller-sha256',expected_controller,'--tool-root',base/'runtime/tools','--runtime',base/'runtime','--output',base/'native17','--geo-csv',base/'runtime/native-inputs/current-geo/IP2LOCATION-LITE-DB1.CSV','--geo-sha256','9b207eedfff757c9e58d6d5655424ca0ad4af86e69a78148f9384029e37ea714']
with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
 image_future=executor.submit(build_image);media_future=executor.submit(run,'native17-prepare',media)
 outcomes=image_future.result()+[media_future.result()]
report={'source_manifest_sha256':manifest,'controller_sha256':expected_controller,'native_execution':False,'outcomes':outcomes,'result':'PASS' if all(r['exit_code']==0 for r in outcomes) else 'FAIL'}
(base/'runtime/post-source17-builds.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report),flush=True)
raise SystemExit(0 if report['result']=='PASS' else 1)
