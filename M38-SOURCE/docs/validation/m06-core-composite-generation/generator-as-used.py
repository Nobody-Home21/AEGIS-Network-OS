from pathlib import Path
import datetime,difflib,hashlib,json,re,subprocess
BASE=Path('/workspace/scratch/3f2eeb6a9ba3');REPO=BASE/'aegis-work/aegis-network-os';RUN=Path('/tmp/aegis-source-candidate9-run3');CONTROLLER=RUN/'bin/aegis';EXPECTED='aef6d29aa8479bce1b4f719ece1ee62d16bea3d81c12ee57dc201aabe4dea31b'
OUTPUT=REPO/'appliance/validation/fixtures/core-cli-composite';WORK=Path('/tmp/aegis-core-cli-composite9-generation');DOCS=REPO/'docs/validation/m06-core-composite-generation'
def sha(data):return hashlib.sha256(data).hexdigest()
def reference(p):
    data=p.read_bytes();return {'path':str(p),'bytes':len(data),'sha256':sha(data)}
assert CONTROLLER.is_file() and not CONTROLLER.is_symlink() and sha(CONTROLLER.read_bytes())==EXPECTED
assert not OUTPUT.exists() and not WORK.exists() and not DOCS.exists();WORK.mkdir(mode=0o700)
manifest=json.loads((RUN/'frozen-inputs.json').read_text());frozen={r['path']:r for r in manifest['inputs']}
source=[('ipv4',REPO/'tests/policy-fixtures','07-services-protocols')]
for family,parent in [('ipv4',REPO/'tests/policy-fixtures'),('ipv6',REPO/'appliance/validation/fixtures/inspection-ipv6')]:
    for name in ['01-default','03-features-ips-closed','04-features-ips-bypass']:source.append((family,parent,name))
marker=b'# AEGIS Geo policy v1\n'
suffix_shape=re.compile(rb'\A# AEGIS Geo policy v1\n# management-sha256 ([0-9a-f]{64})\nadd table inet aegis_geo\ndelete table inet aegis_geo\ntable inet aegis_geo \{\n  comment "aegis:geo:v1"\n\}\n# AEGIS queue classification v1\nadd table inet aegis_qos\ndelete table inet aegis_qos\ntable inet aegis_qos \{\n  comment "aegis:qos:v1"\n\}\n\Z')
rows=[];protected=[];compiled=[]
for family,parent,name in source:
    policy=parent/(name+'.json');original=parent/(name+'.nft');pbytes=policy.read_bytes();obytes=original.read_bytes()
    for p,data in [(policy,pbytes),(original,obytes)]:
        rel=p.relative_to(REPO).as_posix();assert sha(data)==frozen[rel]['sha256'] and len(data)==frozen[rel]['bytes'];protected.append((p,sha(data)))
    value=json.loads(pbytes);assert not value.get('geo',{}).get('enabled',False) and not value.get('qos',{}).get('enabled',False)
    destination=WORK/(family+'-'+name+'.nft');command=[str(CONTROLLER),'compile','--config',str(policy),'--output',str(destination)]
    start=datetime.datetime.now(datetime.timezone.utc);result=subprocess.run(command,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,check=False)
    log={'command':command,'exit_code':result.returncode,'started_at':start.isoformat(),'stdout':result.stdout.decode(errors='replace'),'stderr':result.stderr.decode(errors='replace')};assert len(result.stdout)+len(result.stderr)<=65536
    (WORK/(family+'-'+name+'.command.json')).write_text(json.dumps(log,indent=2)+'\n');assert result.returncode==0,(name,log)
    full=destination.read_bytes();assert full.count(marker)==1;main,suffix_body=full.split(marker,1);suffix=marker+suffix_body;matched=suffix_shape.fullmatch(suffix);assert matched,(name,'unexpected extension output')
    # This is an exact, fixed harmless disabled-extension shape. The sole
    # variable is one64-hex hash comment; no chain, rule, verdict or hook is admitted.
    assert len(suffix)==345 and b' chain ' not in suffix and b' hook ' not in suffix
    if family=='ipv4':
        assert marker not in obytes and main==obytes,(name,'main golden changed')
        kind='main_table_only';diff=''.join(difflib.unified_diff(obytes.decode().splitlines(keepends=True),full.decode().splitlines(keepends=True),fromfile='original/'+original.relative_to(REPO).as_posix(),tofile='native/'+family+'/'+name+'.nft'))
    else:
        assert obytes.count(marker)==1 and full==obytes,(name,'existing IPv6 composite changed')
        original_main,original_suffix=obytes.split(marker,1);assert original_main==main and marker+original_suffix==suffix
        kind='already_complete_composite';diff=''
    (WORK/(family+'-'+name+'.patch')).write_text(diff)
    relative=Path(family)/(name+'.nft');compiled.append((relative,full))
    rows.append({'family':family,'name':name,'policy':reference(policy),'original_golden':reference(original),'original_golden_kind':kind,'unchanged_main_bytes':len(main),'unchanged_main_sha256':sha(main),'full_cli_bytes':len(full),'full_cli_sha256':sha(full),'output_relative_path':relative.as_posix(),'disabled_extension_suffix':{'bytes':len(suffix),'sha256':sha(suffix),'management_fingerprint_comment':matched.group(1).decode(),'exact_reviewed_text':suffix.decode(),'shape':'Two exact add/delete/empty-owned-table resets; no hooks, chains, rules or verdicts; only the management fingerprint comment varies'},'main_matches_original':True,'original_full_composite_identical':kind=='already_complete_composite','command_receipt':family+'-'+name+'.command.json','diff':family+'-'+name+'.patch'})
assert len(rows)==7 and len({str(r) for r,_ in compiled})==7
# Meaningful constrained negative checks: shape validation must not silently
# accept active enforcement or arbitrary extra text appended to the resets.
example=compiled[0][1].split(marker,1)[1];valid=marker+example
negative=[valid+b'add rule inet aegis_geo x accept\n',valid.replace(b'  comment "aegis:geo:v1"\n',b'  chain input { type filter hook input priority -20; policy accept; }\n'),valid.replace(b'delete table inet aegis_qos\n',b''),valid.replace(b'\n# management-sha256 ',b'\n# management-sha256 Z')]
assert suffix_shape.fullmatch(valid) and all(suffix_shape.fullmatch(x) is None for x in negative)
for p,digest in protected:assert sha(p.read_bytes())==digest
assert sha(CONTROLLER.read_bytes())==EXPECTED
OUTPUT.mkdir();DOCS.mkdir()
for relative,data in compiled:
    p=OUTPUT/relative;p.parent.mkdir(exist_ok=True)
    with p.open('xb') as f:f.write(data)
    assert sha(p.read_bytes())==sha(data)
report={'schema_version':1,'result':'PASS_COMPILER_FIXTURE_GENERATION','scope':'Separate exact9 CLI composite native comparison fixtures only; no native kernel check, packet gate, controller rebuild or original golden modification','generated_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'controller':reference(CONTROLLER),'source_manifest':reference(RUN/'frozen-inputs.json'),'source_result':reference(RUN/'source-results.json'),'source_inputs_unchanged':True,'original_policies_and_goldens_unchanged':True,'production_source_changed':False,'rust_main_table_goldens_changed':False,'fixtures':rows,'fixture_count':7,'ipv4_main_goldens_preserved':4,'ipv6_existing_composites_identical':3,'constrained_suffix_negative_checks':{'passed':4,'cases':['appended rule','inserted hooked chain','missing owned-table reset','malformed fingerprint comment']},'native_comparison_contract':'Native child scripts must retain full byte-for-byte CLI-output comparison against these complete files; do not strip extension output or accept arbitrary suffixes.','native_result':'PENDING_SEPARATE_GUEST_RECEIPT','required_media_mapping':{'services07':'fixtures/07-services-protocols.nft uses ipv4/07-services-protocols.nft; JSON and DNS/actions fixtures remain original','inspection4':'inspection4/<name>.nft uses ipv4/<name>.nft plus original IPv4 JSON; pass AEGIS_INSPECTION_FIXTURES=/run/m04-media/inspection4','inspection6':'inspection6/<name>.nft uses ipv6/<name>.nft plus original IPv6 JSON; existing explicit selector remains'},'reviewed_compiler_sources':[reference(REPO/x) for x in ['src/main.rs','src/extensions.rs','src/geo.rs','src/qos.rs']]}
encoded=(json.dumps(report,indent=2)+'\n').encode();(OUTPUT/'GENERATION.json').write_bytes(encoded);(DOCS/'RESULTS.json').write_bytes(encoded)
for p in WORK.iterdir():
    if p.suffix in ['.json','.patch']:(DOCS/p.name).write_bytes(p.read_bytes())
(DOCS/'generator-as-used.py').write_bytes(Path(__file__).read_bytes())
print(json.dumps({'result':report['result'],'fixture_count':7,'main_unchanged':4,'ipv6_full_unchanged':3,'generation_sha256':sha(encoded),'output':str(OUTPUT),'docs':str(DOCS),'outputs':[{'path':r['output_relative_path'],'sha256':r['full_cli_sha256'],'bytes':r['full_cli_bytes']} for r in rows]},indent=2))
