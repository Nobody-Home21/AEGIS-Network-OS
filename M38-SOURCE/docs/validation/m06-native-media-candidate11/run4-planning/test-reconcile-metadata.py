#!/usr/bin/env python3
"""Inert metadata tests only; this script must not call any native executable."""
from pathlib import Path
import ast, copy, hashlib, json, runpy, subprocess
ROOT=Path('/workspace/scratch/3f2eeb6a9ba3/aegis-work/aegis-network-os')
OUT=ROOT/'docs/validation/m06-native-media-candidate11/run4-planning'
RUNNER=Path('/tmp/aegis-native11-case-reconcile-run4.py')
rows=[]
original_run=subprocess.run

def refuse_subprocess(*args,**kwargs):
 raise AssertionError('No subprocess or ELF is allowed in inert metadata controls')
subprocess.run=refuse_subprocess
try:
 module=runpy.run_path(str(RUNNER),run_name='inert_native_reconcile_guard_review')
 gate=module['require_complete_source'];bindings=module['require_plan_bindings']
 H='1'*64;F='2'*64
 valid={'result':'PASS','failed':0,'all_inputs_unchanged':True,'production_inputs_unchanged':True,
  'native_execution':False,'native_ignored_tests_are_passes':False,'test_profile':'release',
  'frozen_manifest_sha256':F,'finished_at':'synthetic inert example',
  'targets':[{'target':'test:example','result':'PASS','passed':1,'failed':0,'ignored':0},
             {'target':'doc:example','result':'PASS','passed':0,'failed':0,'ignored':0}],
  'expected_targets':['test:example','doc:example'],'suite_results':2,'passed':1,'ignored':0}
 complete={'source_matrix_complete':True,'source_results_sha256':H,'frozen_manifest_sha256':F}
 def check(name,fn,expected):
  try:fn()
  except (RuntimeError,KeyError,ValueError):actual='REFUSED'
  else:actual='ACCEPTED_METADATA_ONLY'
  assert actual==expected,(name,actual,expected)
  rows.append({'name':name,'expected':expected,'observed':actual,'result':'PASS'})
 check('synthetic complete target/doctest metadata only',lambda:gate(valid,complete,H,F,F),'ACCEPTED_METADATA_ONLY')
 for field,value in [('result','INCOMPLETE'),('failed',1),('all_inputs_unchanged',False),('production_inputs_unchanged',False),
  ('native_execution',True),('native_ignored_tests_are_passes',True),('test_profile','debug'),('finished_at',None),('frozen_manifest_sha256','3'*64)]:
  r=copy.deepcopy(valid);r[field]=value
  check('refuse report '+field,lambda r=r:gate(r,complete,H,F,F),'REFUSED')
 for field,value in [('source_matrix_complete',False),('source_results_sha256','3'*64),('frozen_manifest_sha256','3'*64)]:
  c=copy.deepcopy(complete);c[field]=value
  check('refuse controller receipt '+field,lambda c=c:gate(valid,c,H,F,F),'REFUSED')
 check('refuse different requested final manifest',lambda:gate(valid,complete,H,F,'3'*64),'REFUSED')
 for name,change in [
  ('missing doctest',lambda r:r['targets'].pop()),
  ('duplicate target',lambda r:r['targets'].append(copy.deepcopy(r['targets'][0]))),
  ('failed target despite PASS headline',lambda r:r['targets'][0].update(result='FAIL')),
  ('unaccounted result count',lambda r:r.update(passed=2)),
  ('incomplete suite count',lambda r:r.update(suite_results=1))]:
  r=copy.deepcopy(valid);change(r)
  check('refuse '+name,lambda r=r:gate(r,complete,H,F,F),'REFUSED')
 old=Path('/tmp/aegis-source-candidate10-run3')
 r=json.loads((old/'source-results.json').read_text());c=json.loads((old/'controller.json').read_text())
 sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
 check('actual preserved run3 FAIL652/2/20 refused',lambda:gate(r,c,sha(old/'source-results.json'),sha(old/'frozen-inputs.json'),sha(old/'frozen-inputs.json')),'REFUSED')
 frozen=json.loads(Path('/tmp/aegis-source-candidate10-run4/frozen-inputs.json').read_text())
 frozen_sha=sha(Path('/tmp/aegis-source-candidate10-run4/frozen-inputs.json'))
 plan=json.loads((OUT/'CASE-INVENTORY-PLAN.json').read_text())
 check('actual run4 source-only plan bindings',lambda:bindings(plan,frozen,frozen_sha),'ACCEPTED_METADATA_ONLY')
 for name,change in [
  ('wrong plan manifest',lambda p:p['source_qualification']['frozen_manifest'].update(sha256='3'*64)),
  ('stale diagnostic source',lambda p:p['source_files'][0].update(sha256='3'*64)),
  ('stale production source',lambda p:p['implementation_source_bindings'][0].update(sha256='3'*64)),
  ('wrong target source',lambda p:p['cases'][0].update(source_file='tests/native_utm.rs')),
  ('path escape',lambda p:p['source_files'][0].update(path='../unqualified'))]:
  p=copy.deepcopy(plan);change(p)
  check('refuse '+name,lambda p=p:bindings(p,frozen,frozen_sha),'REFUSED')
 tree=ast.parse(RUNNER.read_text());main=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='main')
 gates=[n.lineno for n in ast.walk(main) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='require_complete_source']
 runs=[n.lineno for n in ast.walk(main) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and isinstance(n.func.value,ast.Name) and n.func.value.id=='subprocess']
 assert len(gates)==1 and len(runs)==1 and gates[0]<runs[0]
 rows.append({'name':'AST complete-source guard precedes the sole bounded --list subprocess call','result':'PASS','guard_line':gates[0],'subprocess_line':runs[0]})
 assert '--source-dir' in RUNNER.read_text() and '--source-manifest-sha256' in RUNNER.read_text()
 assert '45ee2a38c00d4a73' not in RUNNER.read_text() and '9cc49c73d68ea091' not in RUNNER.read_text()
 assert (OUT/'reconcile.py').read_bytes()==RUNNER.read_bytes()
 rows.append({'name':'runner accepts final plan/source identities without stale run3/controller constants','result':'PASS'})
 compile(RUNNER.read_text(),str(RUNNER),'exec')
 rows.append({'name':'prepared runner Python syntax','result':'PASS'})
finally:subprocess.run=original_run
result={'schema':1,'result':'INERT_GUARD_CONTROLS_PASS','checks':len(rows),'failures':0,'cases':rows,
 'runner':{'path':str(RUNNER),'bytes':RUNNER.stat().st_size,'sha256':hashlib.sha256(RUNNER.read_bytes()).hexdigest()},
 'case_plan':{'path':str(OUT/'CASE-INVENTORY-PLAN.json'),'sha256':hashlib.sha256((OUT/'CASE-INVENTORY-PLAN.json').read_bytes()).hexdigest()},
 'execution':{'metadata_only':True,'native_subprocess_allowed':False,'compiled_elf_listing':False,'cargo':False,'guest':False},
 'scope':'Valid synthetic metadata was accepted only by a pure validator. Actual failed run3 metadata was refused. No complete source result, compiled inventory, or native behavior is qualified by these controls.'}
with (OUT/'RECONCILIATION-GUARD-CONTROLS.json').open('x') as f:json.dump(result,f,indent=2);f.write('\n')
(OUT/'test-reconcile-metadata.py').write_bytes(Path(__file__).read_bytes())
print(json.dumps({'result':result['result'],'checks':len(rows),'failures':0,'receipt_sha256':hashlib.sha256((OUT/'RECONCILIATION-GUARD-CONTROLS.json').read_bytes()).hexdigest()}))
