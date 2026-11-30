#!/usr/bin/env python3
"""Create a fresh source-scan plan; no compiler, test ELF, exporter, media or guest execution."""
from pathlib import Path
import copy, datetime, difflib, hashlib, json, re, runpy, stat

ROOT=Path('/workspace/scratch/3f2eeb6a9ba3/aegis-work/aegis-network-os')
BASE=ROOT/'docs/validation/m06-native-media-candidate11'
OUT=BASE/'run4-planning'
SOURCE=Path('/tmp/aegis-source-candidate10-run4')
FROZEN_SHA='4da465ead14d4533f36764346c042539944951b49e0470dd25c184f3085327ea'
ARCHIVE_SHA='b9f41b37695e2a72a4ee908fb520e98db932f362651c56c3ec4b05e94b0e5c92'
NOW=datetime.datetime.now(datetime.timezone.utc).isoformat()
OLD_HASHES={
 'CASE-INVENTORY-PLAN.json':'809dd18cfacc7b9683d814c4aba3061d77a9f2d43e8713942bb07c87ec341dcc',
 'REBUILD-PLAN.json':'75de1ee14e4abd1f802df54a0c7ec5e7637b0f4bf60362d24fe06a9fba63b79e',
 'PLAN-READINESS.json':'91b2cc025e70b735677f30fdd9471e47da7dbc9e40e7cd279365cd378a21c145'}

def rec(path):
 p=Path(path);p=p if p.is_absolute() else ROOT/p
 a=p.lstat();assert stat.S_ISREG(a.st_mode),p
 with p.open('rb') as f:h=hashlib.file_digest(f,'sha256').hexdigest()
 b=p.lstat();assert (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_mode)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_mode),p
 return {'path':str(p.relative_to(ROOT)) if p.is_relative_to(ROOT) else str(p),'bytes':a.st_size,'sha256':h,'mode':stat.S_IMODE(a.st_mode)}

def read(path):return json.loads(Path(path).read_text())
def write(name,value):
 p=OUT/name
 with p.open('x') as f:json.dump(value,f,indent=2);f.write('\n')
 return rec(p)

def refs(paths):return [rec(p) for p in paths]

assert not OUT.exists()
old_records={n:rec(BASE/n) for n in OLD_HASHES}
assert all(old_records[n]['sha256']==sha for n,sha in OLD_HASHES.items())
frozen_record=rec(SOURCE/'frozen-inputs.json');assert frozen_record['sha256']==FROZEN_SHA
frozen=read(SOURCE/'frozen-inputs.json');entries={e['path']:e for e in frozen['inputs']}
assert len(entries)==len(frozen['inputs'])==343
archive_record=rec(SOURCE/'frozen-inputs.tar.gz');assert archive_record['sha256']==ARCHIVE_SHA
assert archive_record['bytes']==21500748
assert all(archive_record[k]==frozen['snapshot'][k] for k in ['bytes','sha256','mode'])
qualifier=ROOT/'scripts/qualify-source.py';assert rec(qualifier)['sha256']==entries['scripts/qualify-source.py']['sha256']
helpers=runpy.run_path(str(qualifier),run_name='read_only_native_plan_source_snapshot')
assert helpers['snapshot'](ROOT)==frozen['inputs']
rows=[]
for file in sorted((ROOT/'tests').glob('*.rs')):
 lines=file.read_text().splitlines()
 for i,line in enumerate(lines):
  m=re.fullmatch(r'\s*#\[ignore(?:\s*=\s*"(.*)")?\]\s*',line)
  if not m:continue
  n=re.search(r'\b(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(', '\n'.join(lines[i+1:i+10]))
  assert n,(file,i+1)
  rows.append({'target':'test:'+file.stem,'case':n.group(1),'source_file':str(file.relative_to(ROOT)),
               'source_ignore_line':i+1,'ignore_reason':m.group(1) or ''})
assert len(rows)==20 and len({x['target'] for x in rows})==12
old_case=read(BASE/'CASE-INVENTORY-PLAN.json');old_rebuild=read(BASE/'REBUILD-PLAN.json')
assert {(r['target'],r['case']) for r in rows}=={(c['target'],c['case']) for c in old_case['cases']}
scan={(r['target'],r['case']):r for r in rows}
source_files=refs(sorted({r['source_file'] for r in rows}))
implementation_paths=sorted({p for p in entries if p.startswith(('src/','web/','config/')) or p in ('Cargo.toml','Cargo.lock','build.rs')} | {
 'appliance/buildroot/board/x86_64/overlay/etc/init.d/S40aegis','tests/advanced_ha_wg.rs',
 'tests/services_independent.rs','tests/services_optional_defaults.rs','tests/provider_credentials.rs'})
implementation=refs(implementation_paths)
for item in source_files+implementation:
 assert all(item[k]==entries[item['path']][k] for k in ['bytes','sha256','mode'])
old_run=Path('/tmp/aegis-source-candidate10-run3');old_report=read(old_run/'source-results.json')
assert (old_report['result'],old_report['passed'],old_report['failed'],old_report['ignored'])==('FAIL',652,2,20)
historical_run3={'source_directory':str(old_run),'status':'FAIL','passed':652,'failed':2,'ignored':20,
 'all_inputs_unchanged':old_report['all_inputs_unchanged'],'report':rec(old_run/'source-results.json'),
 'frozen_manifest':rec(old_run/'frozen-inputs.json'),'completed_controller_record':rec(old_run/'controller.json'),
 'qualified_for_native_reuse':False,'outcomes_inherited':False}
source_qualification={'source_directory':str(SOURCE),'frozen_manifest':frozen_record,'source_archive':archive_record,
 'frozen_input_count':343,'frozen_input_verification':'All current paths/bytes/modes/mtime values match the actual run4 snapshot at planning time.',
 'full_source_result':'PENDING','compiled_case_reconciliation':'PENDING','controller':None,
 'ordinary_source_counts':None,'native_results':'PENDING','no_historical_pass_inheritance':True,
 'required_guards':['Complete PASS, failed=0 and complete expected target/doctest inventory',
 'Every frozen input unchanged; controller/result/manifest/archive digest readback',
 'Release opt_level=s, debug_assertions=false and test=true for each preserved diagnostic',
 'Exact preserved ordinary mode0755 executable bytes/hash from this final source run',
 'Actual compiled all/ignored --list names must match the20-case plan and source report before any native scheduling']}
image_reviews=refs(['docs/validation/m06-engineering-release-isolation/WRAPPER-READY.json',
 'docs/validation/m06-engineering-release-isolation/INDEPENDENT-REVIEW.json',
 'docs/validation/m06-image11-preparation/assemble-engineering-candidate11.py',
 'docs/validation/m06-image11-preparation/derive-final11-qa.py'])
external_groups={
 'managed_family_s40':refs(['docs/validation/m06-managed-family-lifecycle-supplement/PREPARATION.json',
 'docs/validation/m06-managed-family-lifecycle-supplement/INDEPENDENT-REVIEW.json',
 'docs/validation/m06-managed-family-lifecycle-supplement/managed-family-lifecycle.py',
 'docs/validation/m06-managed-family-lifecycle-supplement/run-managed-family-core.py']),
 'installed_family':refs(['docs/validation/m06-installed-family-persistence/PREPARATION.json',
 'docs/validation/m06-installed-family-persistence/INDEPENDENT-REVIEW.json',
 'docs/validation/m06-installed-family-persistence/installed-family-persistence.py',
 'docs/validation/m06-installed-family-persistence/run-installer-lifecycle-supplements.py']),
 'optical_isolation':refs(['docs/validation/m06-engineering-optical-supplement/revision2/PREPARATION.json',
 'docs/validation/m06-engineering-optical-supplement/revision2/INDEPENDENT-REVIEW.json',
 'docs/validation/m06-engineering-optical-supplement/revision2/optical-isolation.py']),
 'run4_rebinding':refs(['docs/validation/m06-run4-external-rebinding/INVENTORY.json'])}
dns_application=refs(['docs/validation/m06-run3-corrective-scope/native-dns-application/APPLIED.json',
 'docs/validation/m06-run3-corrective-scope/native-dns-application/PROPOSAL.json'])
markers=['independent_family_switches=1','ra_only_no_udp547=1','stateless_no_ra_information=1',
 'ipv6_empty_dns_default=1','ipv6_dns_suppression=1','advertised_link_local_dns_query=1']
native_text=(ROOT/'tests/native_advanced_services.rs').read_text()
assert all(native_text.count(marker)==1 for marker in markers)
original_stages=['families-both','families-v4-disabled','families-v6-disabled','families-dhcpv6-without-ra',
 'families-stateless-without-ra','families-ra-only','families-disabled','families-restored']
assert all(native_text.count('"'+stage+'"')==1 for stage in original_stages)
ordinary=['information_reply_validation_requires_identity_dns_and_no_address_allocation',
 'recursive_dns_options_require_complete_live_router_advertisements',
 'advertised_local_dns_reply_requires_question_owner_and_exact_answer']
assert all(re.search(r'#\[test\]\s*fn '+name+r'\(',native_text) for name in ordinary)
dns_stages=[
 {'stage':'default-on','core_dns_enabled':True,'exact_ipv6_interface_listed':True,
  'expected':['Correlated DHCPv6 Information-Reply option23 equals actual router link-local',
              'Source-bound live RA with expected autonomous prefix and same RDNSS',
              'Actual UDP53 query to advertised scoped link-local returns the exact fixture local A record']},
 {'stage':'default-dns-off','core_dns_enabled':False,'exact_ipv6_interface_listed':True,
  'expected':['Positive correlated Information-Reply with option23 absent',
              'Source-bound live RA/prefix continues with RDNSS absent','Independent DHCPv6/RA process remains present; core DNS absent']},
 {'stage':'default-interface-unlisted','core_dns_enabled':True,'exact_ipv6_interface_listed':False,
  'expected':['Positive correlated Information-Reply with option23 absent',
              'Source-bound live RA/prefix continues with RDNSS absent','Core DNS runs on another configured interface; separate IPv6 engine remains present']}]
for d in dns_stages:
 assert '"'+d['stage']+'"' in native_text
 d['native_result']='PENDING'
dns_scope={'nested_helper':'test_ipv6_dns_defaults','source':rec('tests/native_advanced_services.rs'),
 'compiler_source':rec('src/advanced.rs'),'compiler_contract':'Separate port=0 IPv6 engine; empty DNS defaults to tagged [fe80::] only when core LAN DNS is enabled and listens on the exact interface. Explicit DNS servers are unchanged.',
 'stages':dns_stages,'new_stage_count':3,'new_ordinary_parser_tests':ordinary[1:],
 'ordinary_parser_tests_in_target':ordinary,'new_ignored_cases':0,'native_result':'PENDING',
 'bounds':{'information_request':{'attempts':4,'seconds':12,'received_bytes':4097,'accepted_bytes_max':4096,'packets_max':64},
           'router_advertisement':{'solicitations':4,'seconds':8,'receive_ms':250,'received_bytes':4097,'accepted_bytes_max':4096,'packets_max':128},
           'local_dns_query':{'attempts':3,'seconds':6,'receive_ms':250,'received_bytes':513,'accepted_bytes_max':512}},
 'limits':['Server identifier presence/shape is checked; equality to a pre-known server DUID is not claimed.',
           'Only the positive default-on stage queries the actual advertised resolver; suppression stages require positive DHCPv6/RA packets with DNS options absent.',
           'Fixture-owned foreground processes do not establish S40 nobody UID, protected API status or reboot persistence. Separate product lifecycle supplements remain required.'],
 'application_evidence':dns_application}

case=copy.deepcopy(old_case)
for key in ['prior_plan','prior_revision','stateless_information_proposal','stateless_information_application','current_image_wrapper_independent_review']:
 case.pop(key,None)
case.update(schema=2,recorded_at=NOW,status='RUN4_SOURCE_SCAN_PLAN_READY_FULL_SOURCE_AND_NATIVE_PENDING',
 inventory_method='Current Rust ignore annotations scanned as source only; exact compiled all/ignored --list is mandatory after complete run4 PASS.',
 prior_revision=old_records['CASE-INVENTORY-PLAN.json'],source_files=source_files,
 implementation_source_bindings=implementation,source_qualification=source_qualification,historical_run3=historical_run3,
 current_image_wrapper_reviews=image_reviews,external_supplement_bindings=external_groups,
 final_image={'version':'0.6.0-engineering11','path_when_constructed':'/tmp/aegis-engineering06-candidate11','manifest':None,'controller':None,'result':'PENDING','historical_results_inherited':False})
for c in case['cases']:
 c.update(scan[(c['target'],c['case'])])
 if c.get('wrapper'):
  c['wrapper']=rec(c['wrapper']['path'])
  assert all(c['wrapper'][k]==entries[c['wrapper']['path']][k] for k in ['bytes','sha256','mode'])
 c['fresh_executable'].update(path=None,bytes=None,sha256=None)
 c['new_source_result']='PENDING'
 c['new_image_result']='PENDING' if c['category']=='native_guest' else 'NOT_APPLICABLE'
 c['fresh_case_result']='PENDING'
case['source_and_artifact_requirements']=source_qualification['required_guards']+[
 'Bind exact new controller/image/root/kernel/media identities for every native result; no interrupted/failed/historical artifact substitution.',
 'Preserve all failed and infrastructure attempts separately; source ignored counts never become ordinary test passes.']
case['new_family_coverage'].update(original_switch_stage_count=8,original_switch_stages=original_stages,
 dns_default_stage_count=3,total_family_and_dns_stages=11,planned_marker_fields=markers,
 dns_default_extension=dns_scope,ordinary_parser_tests_in_target=ordinary,new_ordinary_parser_tests_in_run4=2,
 compiled_and_native_result='PENDING')
case['new_family_coverage']['currently_implemented_stages']=11
case['new_family_coverage']['stateless_without_ra_information_exchange']='Applied source retains the original stateless-without-RA Information-Request/Reply, exact DNS option and no-IA/no-RA controls; fresh full-source and native results remain pending.'
case['ha_wireguard_source_coverage'].update(source=rec('tests/advanced_ha_wg.rs'),fresh_source_result='PENDING')
case['execution']={'source_scan':True,'frozen_source_readback':True,'cargo':False,'compiled_harness_listing':False,'exporter':False,'image':False,'guest':False}
ids=['granular-readback','supplied-csv-capacity','core-packets','managed-family-s40','immutable-root','installer-bios','installer-uefi','qa-bios','qa-uefi']
for g,ident in zip(case['additional_required_gates_outside_20'],ids):
 g.update(gate_id=ident,ordinary_source_pass_credit=0,result='PENDING',historical_passes_inherited=False)
 if ident=='managed-family-s40':g['external_supplement']='managed_family_s40'
 if ident.startswith('installer-'):
  g['preserved_original_assertion_statements']=85
  g['executing_wrapper']='docs/validation/m06-installed-family-persistence/run-installer-lifecycle-supplements.py'
for firmware in ('bios','uefi'):
 case['additional_required_gates_outside_20'] += [
  {'gate_id':'optical-isolation-'+firmware,'name':firmware.upper()+' both-direction engineering optical isolation and cold return',
   'status':'PENDING_NEW_IMAGE','result':'PENDING','run_with':'installer-'+firmware,'external_supplement':'optical_isolation',
   'scope':'Exact old/new protected release and immutable-root identity, transient RAM DNS/password writes, unchanged full disk bytes, old/new disk-only cold return.',
   'additional_boots':4,'ignored_case_credit':0,'ordinary_source_pass_credit':0,'historical_passes_inherited':False},
  {'gate_id':'installed-family-'+firmware,'name':firmware.upper()+' installed independent-family configuration and S40 identity across existing disk-only reboot',
   'status':'PENDING_NEW_IMAGE','result':'PENDING','run_with':'installer-'+firmware,'external_supplement':'installed_family',
   'scope':'Separate VLAN38 with retained disabled DHCPv4 pool and active DHCPv6/RA; exact API configuration, S40 UID/argv/config/executable/lease-path status and distinct boot UUID.',
   'limits':'No issued IPv4/IPv6 lease or DHCP/RA packet continuity through reboot is claimed. Original positive topology/routes/DNS checks remain exercised.',
   'additional_boots':0,'ignored_case_credit':0,'ordinary_source_pass_credit':0,'historical_passes_inherited':False}]
case['preparation_disclosure'] += ['Run3 ended FAIL652/2/20ignored; its successful component targets do not qualify its artifacts for this final native plan.',
 'The13 additional gate entries describe scopes; optical/installed-family entries are composed into their existing BIOS/UEFI installer flows and are not additional ignored Rust cases.']

rebuild=copy.deepcopy(old_rebuild)
for key in ['prior_plan','prior_revision','stateless_information_proposal','stateless_information_application','current_image_wrapper_independent_review']:
 rebuild.pop(key,None)
rebuild.update(schema=3,recorded_at=NOW,status='RUN4_PREPARED_PLAN_NOT_EXECUTED',
 prior_revision=old_records['REBUILD-PLAN.json'],source_qualification=source_qualification,historical_run3=historical_run3,
 source_files=source_files,implementation_source_bindings=implementation,
 current_input_observations=refs(sorted({x['path'] for x in old_rebuild['current_input_observations']} | {x['path'] for x in source_files})),
 current_image_wrapper_reviews=image_reviews,external_supplement_bindings=external_groups)
rebuild['mapping_helper'].update(binding=rec('docs/validation/m06-native-media-candidate11/prepare.py'),final_source_directory=str(SOURCE))
rebuild['family_switch_extension'].update(dns_default_extension=dns_scope,required_full_marker_fields=markers,
 original_switch_stage_count=8,dns_default_stage_count=3,total_family_and_dns_stages=11,
 ordinary_parser_tests_in_target=ordinary,new_ordinary_parser_tests_in_run4=2,full_source_result='PENDING',native_result='PENDING')
rebuild['family_switch_extension']['prepared_additional_stage']['status']='APPLIED_SOURCE_FULL_RUN4_AND_NATIVE_PENDING'
rebuild['ha_wireguard_coverage']['required_source_result']='PENDING complete run4; historical source/scoped tests are not substituted.'
rebuild['image_construction_delta']={'allowed_changed_paths':['usr/bin/aegis','etc/init.d/S40aegis','etc/aegis/release.json'],
 'controller':'Exact eventual complete-run4 controller digest, not a historical optimized binary',
 'S40_source':rec('appliance/buildroot/board/x86_64/overlay/etc/init.d/S40aegis'),
 'protected_release':rec('docs/validation/m06-engineering-release-isolation/release-engineering11.json'),
 'version':'0.6.0-engineering11','release_sequence':600,'state_schema':4,
 'verification':'Full actual original/new root inventories; only exact three reviewed paths and necessary parent-directory encoded sizes may differ; validate ancestry and new bootstrap root pin.',
 'qa_versions':'Fresh public-only601/602 derivatives from the same engineering11 protected version.',
 'image_construction_result':'PENDING','image11_native_results_inherited':False}
rebuild['sequence']=[
 'Run4 actual343-input source snapshot is captured; full release-profile matrix and new DOM gate remain pending. Matching Python gate is separately recorded by OS.',
 'After complete source PASS, reconcile every preserved all/ignored ELF list using the pinned new plan and actual final controller digest.',
 'After explicit resource handoff, use fresh source-run artifacts and exporters for batch/Advanced and separately owned UTM/SSH/coexistence mapping; read back all media members.',
 'Construct image11 from exact image10 substrate with only reviewed controller/S40/protected-release deltas and full inventory verification.',
 'Prioritize the previously failing product supervisor case, then run all20 explicitly mapped cases and separately identified core/S40/installer/QA scopes under one guest lease.',
 'Record exact source/controller/image/root/kernel/media/ELF/report hashes for every fresh result; preserve all historical failed/interrupted evidence and never inherit its passes.']
rebuild['additional_required_gates_outside_20']=copy.deepcopy(case['additional_required_gates_outside_20'])
rebuild['execution']={'source_scan':True,'cargo':False,'compiled_harness_listing':False,'exporter':False,'image':False,'guest':False}

OUT.mkdir(mode=0o755)
for p,n in [(Path('/tmp/aegis-native11-case-reconcile.py'),'reconcile-before.py'),(Path('/tmp/aegis-native11-case-reconcile-run4.py'),'reconcile.py')]:
 (OUT/n).write_bytes(p.read_bytes());(OUT/n).chmod(0o644)
(OUT/'reconcile.diff').write_text(''.join(difflib.unified_diff((OUT/'reconcile-before.py').read_text().splitlines(True),(OUT/'reconcile.py').read_text().splitlines(True),fromfile='previous/reconcile.py',tofile='run4/reconcile.py')))
runner=rec(OUT/'reconcile.py')
case['reconciliation_runner']={'prepared_copy':runner,'private_execution_path':'/tmp/aegis-native11-case-reconcile-run4.py',
 'status':'PREPARED_NOT_EXECUTED','requires_complete_source_pass_before_any_elf':True,
 'required_arguments':['--source-dir','--source-manifest-sha256','--plan','--plan-sha256','--expected-controller-sha256','--output']}
case_record=write('CASE-INVENTORY-PLAN.json',case)
rebuild['case_plan']=case_record
rebuild_record=write('REBUILD-PLAN.json',rebuild)
scan_record=write('SOURCE-SCAN.json',{'schema':1,'recorded_at':NOW,'method':case['inventory_method'],
 'frozen_manifest':frozen_record,'source_files':source_files,'cases':rows,'case_count':20,'harness_count':12,
 'native_named_cases':16,'preparation_or_import_cases':4,'compiled_inventory':'PENDING',
 'native_advanced_ordinary_parser_names':ordinary,'original_family_stages':original_stages,'dns_stages':[s['stage'] for s in dns_stages],
 'marker_fields':markers,'source_inputs_unchanged':True,'elf_executed':False})
readiness={'schema':2,'revision':'run4-source-scan-1','recorded_at':NOW,
 'status':'RUN4_SOURCE_SCAN_MAPPING_READY_FULL_SOURCE_AND_NATIVE_PENDING',
 'prior_revision':old_records['PLAN-READINESS.json'],'case_plan':case_record,'rebuild_plan':rebuild_record,'source_scan':scan_record,
 'source_qualification':source_qualification,'historical_run3':historical_run3,
 'source_annotation_count':20,'native_named_cases':16,'preparation_import_cases':4,'preserved_harnesses_required':12,
 'actual_annotation_inventory':rows,'first_native_priority':'guest_utm_product_supervisor_gate',
 'original_family_switch_stages':8,'new_dns_default_stages':3,'total_family_and_dns_stages':11,
 'new_ordinary_parser_tests_in_run4':2,'native_advanced_ordinary_parser_tests_total':3,'new_ignored_cases':0,
 'source_plan_paths_and_hashes_match':True,'wrappers_match_frozen_manifest':True,
 'all343_source_inputs_match_frozen_manifest':True,'additional_scope_entries_outside20':13,
 'external_supplement_status':'Reviewed preparation only; fresh product/native/installer outcomes PENDING.',
 'reconciliation_runner':case['reconciliation_runner'],'execution':case['execution'],
 'qualification_requirements':source_qualification['required_guards'],
 'scope_note':'Only source annotations and bindings are established here. The active full source result, final controller identity, compiled lists, image construction and all fresh native/exporter cases remain pending.'}
readiness_record=write('PLAN-READINESS.json',readiness)
assert helpers['snapshot'](ROOT)==frozen['inputs']
assert all(rec(BASE/n)==old_records[n] for n in OLD_HASHES)
write('PREPARATION.json',{'schema':1,'recorded_at':NOW,'result':'SOURCE_SCAN_AND_BINDING_PASS_ONLY',
 'outputs':[case_record,rebuild_record,readiness_record,scan_record,runner,rec(OUT/'reconcile-before.py'),rec(OUT/'reconcile.diff')],
 'old_plan_records_unchanged':old_records,'generator':rec(Path(__file__)),
 'all343_frozen_source_inputs_unchanged':True,'complete_source_result':'PENDING','native_results':'PENDING',
 'cargo_or_elf_or_exporter_or_media_or_guest_execution':False})
(OUT/'prepare-plan.py').write_bytes(Path(__file__).read_bytes())
print(json.dumps({'directory':str(OUT),'case_plan':case_record,'rebuild_plan':rebuild_record,'readiness':readiness_record,
 'source_scan':scan_record,'counts':[20,12,16,4],'source_unchanged':True},indent=2))
