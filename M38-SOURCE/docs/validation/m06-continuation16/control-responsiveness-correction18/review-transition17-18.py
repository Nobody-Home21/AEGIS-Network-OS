from pathlib import Path
import hashlib,json,tarfile,importlib.util,re,subprocess
BASE=Path('/workspace/scratch/b970c68c70bb');REPO=BASE/'aegis-checkpoint15/aegis-network-os';OUT=BASE/'control-fix18'

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def rec(p):return {'path':str(p),'bytes':p.stat().st_size,'sha256':sha(p)}
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

m17=BASE/'qualification17/frozen-inputs.json';m18=BASE/'qualification18/frozen-inputs.json'
assert sha(m17)=='0ecb3b335298aa91eea57058d3e356a17d7b1103692f1faa86028b8f79e53ee9'
assert sha(m18)=='2ee311975902052a2d4d99dc4cd82349cb6e369ccbac601e6725aa967e87ad81'
a=json.loads(m17.read_text());b=json.loads(m18.read_text());ar={r['path']:r for r in a['inputs']};br={r['path']:r for r in b['inputs']}
assert set(ar)==set(br) and len(ar)==345
expected=['appliance/validation/control-boundary-native-selftest.sh','src/assessment.rs','src/control.rs','src/server.rs','tests/control_boundary.rs']
changed=[p for p in sorted(ar) if ar[p]!=br[p]]
assert changed==expected,changed
assert a['input_scope']==b['input_scope']
q=module('transition_qualifier',REPO/'scripts/qualify-source.py')
current=q.snapshot(REPO);assert not q.changed_inputs(b['inputs'],current)
for name in changed:
    path=OUT/name
    if name=='tests/control_boundary.rs':path=OUT/'formatted'/name
    assert (REPO/name).read_bytes()==path.read_bytes()

layout=OUT/'transition-audit/source17-layout';assert not layout.exists();layout.mkdir(parents=True)
old_sources={}
archive17=BASE/'qualification17/frozen-inputs.tar.gz';assert sha(archive17)==a['snapshot']['sha256']
with tarfile.open(archive17,'r:gz') as tf:
    names=[]
    for member in tf.getmembers():
        names.append(member.name)
        assert member.isfile() and member.name in ar
        if member.name in changed or member.name=='Cargo.toml' or member.name.endswith('.rs'):
            data=tf.extractfile(member).read();assert hashlib.sha256(data).hexdigest()==ar[member.name]['sha256']
            old_sources[member.name]=data
            if member.name=='Cargo.toml' or member.name.endswith('.rs'):
                p=layout/member.name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
    assert set(names)==set(ar)
assert old_sources['Cargo.toml']==(REPO/'Cargo.toml').read_bytes()
archive18=BASE/'qualification18/frozen-inputs.tar.gz';assert sha(archive18)==b['snapshot']['sha256']
builder=module('transition_engineering_builder',REPO/'appliance/validation/derive-engineering-continuation.py')
targets17=builder.expected_targets_from_source(layout);targets18=builder.expected_targets_from_source(REPO)
assert targets17==targets18 and len(targets18)==40
assert old_sources['tests/control_boundary.rs']==(REPO/'tests/control_boundary.rs').read_bytes()[:len(old_sources['tests/control_boundary.rs'])]
oldassess=old_sources['src/assessment.rs'].decode();newassess=(REPO/'src/assessment.rs').read_text()
assert oldassess[oldassess.index('#[cfg(test)]'):]==newassess[newassess.index('#[cfg(test)]'):]
new_control=(REPO/'src/control.rs').read_text();assert '#[cfg(test)]' not in old_sources['src/control.rs'].decode()
snippet=new_control[new_control.index('#[cfg(test)]'):]
host_names=re.findall(r'#\[(?:tokio::)?test(?:\([^\]]*\))?\]\s*(?:async\s+)?fn\s+([A-Za-z_][A-Za-z_0-9]*)',snippet)
assert len(host_names)==5 and '#[ignore' not in snippet
native_suffix=(REPO/'tests/control_boundary.rs').read_text()[len(old_sources['tests/control_boundary.rs'].decode()):]
assert native_suffix.count('#[test]')==1 and native_suffix.count('#[ignore =')==1
native_name=re.search(r'fn\s+([A-Za-z_][A-Za-z_0-9]*)\s*\(',native_suffix).group(1)
assert native_name=='administrative_lock_does_not_starve_control_health'
wrapper_old=old_sources[expected[0]].decode();wrapper_new=(REPO/expected[0]).read_text()
assert wrapper_new.replace('frontend_keeps_origin_and_body_limits_before_crossing_the_boundary \\\n    administrative_lock_does_not_starve_control_health','frontend_keeps_origin_and_body_limits_before_crossing_the_boundary').replace('"checks":6','"checks":5')==wrapper_old
commit=subprocess.check_output(['git','rev-parse','e508f0ad'],cwd=REPO,text=True).strip()
commit_paths=subprocess.check_output(['git','diff-tree','--no-commit-id','--name-only','-r',commit],cwd=REPO,text=True).splitlines();assert sorted(commit_paths)==expected
again=q.snapshot(REPO);assert not q.changed_inputs(b['inputs'],again)
report={
 'status':'independent_source_transition_review_pass','review_kind':'source_and_registration_transition_only_not_test_pass',
 'source17_manifest':rec(m17),'source18_manifest':rec(m18),'source17_archive':rec(archive17),'source18_archive':rec(archive18),
 'commit':commit,'commit_paths':commit_paths,'input_count_before':345,'input_count_after':345,
 'added_inputs':[],'removed_inputs':[],'changed_paths':changed,'unchanged_input_count':340,'source18_current_inputs_unchanged_before_and_after_review':True,
 'changes':[{'path':p,'before':ar[p],'after':br[p],'exact_reviewed_draft_bytes':True} for p in changed],
 'source_input_scope_unchanged':True,'source_derived_targets_before':targets17,'source_derived_targets_after':targets18,'target_count_before':40,'target_count_after':40,
 'original_native_control_test_file_preserved_as_exact_prefix':True,'existing_assessment_unit_test_module_byte_identical':True,'five_existing_native_wrapper_selectors_preserved':True,
 'new_ordinary_registrations_expected':[{'target':'lib:aegis','name':'control::admitted_blocking_regression_tests::'+name} for name in host_names],
 'new_ignored_registrations_expected':[{'target':'test:control_boundary','name':native_name}],
 'expected_ordinary_test_delta':5,'expected_ignored_test_delta':1,
 'prior_qualified_source_counts':{'passed':664,'failed':0,'ignored':20,'targets':40},
 'candidate_counts_if_all_existing_and_added_tests_are_retained_and_pass':{'passed':669,'failed':0,'ignored':21,'targets':40},
 'source18_test_result_claim':None,'source18_controller_claim':None,
 'scope_limits':['This receipt does not report any source18 test as passed.','Source18 controller, complete registration lists and runtime/native results remain authoritative gate outputs.','Prior source17 source, controller, native PASS and native failure ledgers remain unchanged.'],
 'canonical_source_written':False,
}
(OUT/'SOURCE17-18-INDEPENDENT-TRANSITION.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps({'status':report['status'],'commit':commit,'changed_paths':changed,'unchanged':340,'inputs':345,'targets':40,'expected_added_ordinary':5,'expected_added_ignored':1,'receipt':rec(OUT/'SOURCE17-18-INDEPENDENT-TRANSITION.json')},indent=2))
