from pathlib import Path
import copy, datetime, difflib, hashlib,json,stat
R=Path('/workspace/scratch/3f2eeb6a9ba3/aegis-work/aegis-network-os')
D=R/'docs/validation/m06-native-media-candidate11/run4-planning';O=D/'revision2'
S=Path('/tmp/aegis-source-candidate10-run4')
SHA='1d94dd4831c9907f816b4f9b2ca6f5ba3b142f306e3c2f5eaf73f5a82edc5332'
FROZEN='4da465ead14d4533f36764346c042539944951b49e0470dd25c184f3085327ea'
def rec(p):
 a=p.lstat();assert stat.S_ISREG(a.st_mode)
 b=p.read_bytes();z=p.lstat();assert (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_mode)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_mode)
 return {'path':str(p.relative_to(R)) if p.is_relative_to(R) else str(p),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'mode':stat.S_IMODE(a.st_mode)}
def read(p):return json.loads(p.read_text())
def write(n,x):
 with (O/n).open('x') as f:json.dump(x,f,indent=2);f.write('\n')
 return rec(O/n)
assert not O.exists()
controller=rec(S/'bin/aegis');assert controller['sha256']==SHA and controller['bytes']==9300664 and controller['mode']==0o755
meta_bytes=(S/'controller.json').read_bytes();meta=json.loads(meta_bytes)
assert meta['source_matrix_complete'] is False
assert meta['frozen_manifest_sha256']==FROZEN
assert all(meta['controller'][k]==controller[k] for k in ('sha256','bytes','path'))
assert rec(S/'frozen-inputs.json')['sha256']==FROZEN
old={n:rec(D/n) for n in ('CASE-INVENTORY-PLAN.json','REBUILD-PLAN.json','PLAN-READINESS.json','COMPLETION.json')}
O.mkdir();(O/'controller-at-production-build.json').write_bytes(meta_bytes)
observed={'scope':'OPTIMIZED_PRODUCTION_BUILD_ONLY_FULL_SOURCE_PENDING',
 'source_controller_receipt':str(S/'controller.json'),'preserved_observed_receipt':rec(O/'controller-at-production-build.json'),
 'controller':controller,'version_output':meta['controller']['version_output'],
 'source_matrix_complete_at_observation':False,'elf_executed_by_reviewer':False}
case=read(D/'CASE-INVENTORY-PLAN.json');q=copy.deepcopy(case['source_qualification'])
q['controller']=controller;q['production_build_observation']=observed
assert q['full_source_result']=='PENDING' and q['native_results']=='PENDING'
now=datetime.datetime.now(datetime.timezone.utc).isoformat()
case.update(recorded_at=now,revision='run4-controller-binding-2',prior_revision=old['CASE-INVENTORY-PLAN.json'],source_qualification=q)
case['final_image']['controller']=controller
case['reconciliation_runner']['controller_sha256_argument']=SHA
c=write('CASE-INVENTORY-PLAN.json',case)
rebuild=read(D/'REBUILD-PLAN.json');rebuild.update(recorded_at=now,revision='run4-controller-binding-2',prior_revision=old['REBUILD-PLAN.json'],source_qualification=q,case_plan=c)
rebuild['image_construction_delta']['controller']=controller
b=write('REBUILD-PLAN.json',rebuild)
ready=read(D/'PLAN-READINESS.json');ready.update(recorded_at=now,revision='run4-controller-binding-2',prior_revision=old['PLAN-READINESS.json'],source_qualification=q,case_plan=c,rebuild_plan=b)
ready['reconciliation_runner']=copy.deepcopy(case['reconciliation_runner'])
ready['reconciliation_runner']['prepared_argv_not_executed']=['python3','/tmp/aegis-native11-case-reconcile-run4.py',
 '--source-dir',str(S),'--source-manifest-sha256',FROZEN,'--plan',str(O/'CASE-INVENTORY-PLAN.json'),
 '--plan-sha256',c['sha256'],'--expected-controller-sha256',SHA,'--output','<new empty private reconciliation directory>']
ready['scope_note']='The exact optimized controller is now recorded without executing it. Full source qualification, compiled inventory, image construction, installed lifecycle and every new native/exporter case remain pending.'
p=write('PLAN-READINESS.json',ready)
for n in ('CASE-INVENTORY-PLAN.json','REBUILD-PLAN.json','PLAN-READINESS.json'):
 (O/(n+'.diff')).write_text(''.join(difflib.unified_diff((D/n).read_text().splitlines(True),(O/n).read_text().splitlines(True),fromfile='run4-planning/'+n,tofile='run4-planning/revision2/'+n)))
original_case=read(D/'CASE-INVENTORY-PLAN.json')
for key in ('cases','source_files','implementation_source_bindings','additional_required_gates_outside_20','required_preserved_harnesses','new_family_coverage'):
 assert case[key]==original_case[key]
assert all(rec(D/n)==x for n,x in old.items())
receipt=write('CONTROLLER-BINDING.json',{'schema':1,'recorded_at':now,'result':'PRODUCTION_CONTROLLER_BOUND_QUALIFICATION_PENDING',
 'source_manifest':rec(S/'frozen-inputs.json'),'production_build_observation':observed,
 'outputs':[c,b,p],'prior_plans_unchanged':old,'case_mappings_and_source_bindings_unchanged':True,
 'original_guard_controls':rec(D/'RECONCILIATION-GUARD-CONTROLS.json'),'original_guard_controls_scope':'29 inert checks applied to the unchanged runner and prior source-identical case mappings; no compiled harness execution.',
 'full_source_result':'PENDING','compiled_inventory':'PENDING','image11':'PENDING','installed_lifecycle':'PENDING','native_cases':'PENDING',
 'generator':rec(Path(__file__)),'execution':{'controller':False,'test_elf':False,'cargo':False,'guest':False}})
(O/'bind-controller.py').write_bytes(Path(__file__).read_bytes())
print(json.dumps({'case_plan':c,'rebuild_plan':b,'readiness':p,'binding':receipt},indent=2))
