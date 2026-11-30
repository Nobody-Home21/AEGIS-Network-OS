from pathlib import Path
import hashlib,json,tarfile,tomllib,subprocess,time,os
BASE=Path('/workspace/scratch/b970c68c70bb')
DRAFT=BASE/'control-fix18'
OUT=DRAFT/'product-typecheck'
QUAL=BASE/'qualification17'
OVERLAY=OUT/'overlay'

def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def record(path):return {'path':str(path),'bytes':path.stat().st_size,'sha256':sha(path)}
def save(name,data):(OUT/name).write_text(json.dumps(data,indent=2)+'\n')

assert not OVERLAY.exists()
manifest_path=QUAL/'frozen-inputs.json'
assert sha(manifest_path)=='0ecb3b335298aa91eea57058d3e356a17d7b1103692f1faa86028b8f79e53ee9'
manifest=json.loads(manifest_path.read_text());entries={r['path']:r for r in manifest['inputs']}
archive=QUAL/'frozen-inputs.tar.gz'
assert sha(archive)==manifest['snapshot']['sha256']
changed={'src/control.rs','src/server.rs','src/assessment.rs'}
inputs=[]
with tarfile.open(archive,'r:gz') as tf:
    cargo_bytes=tf.extractfile('Cargo.toml').read()
    assert hashlib.sha256(cargo_bytes).hexdigest()==entries['Cargo.toml']['sha256']
    cargo=tomllib.loads(cargo_bytes.decode())
    for member in tf.getmembers():
        name=member.name
        if not (name.startswith('src/') or name.startswith('web/')):continue
        assert member.isfile() and name in entries
        data=tf.extractfile(member).read()
        assert hashlib.sha256(data).hexdigest()==entries[name]['sha256']
        dest=OVERLAY/name;dest.parent.mkdir(parents=True,exist_ok=True)
        origin='frozen-source17-archive'
        if name in changed:
            data=(DRAFT/name).read_bytes();origin='reviewed-product-draft'
        dest.write_bytes(data)
        inputs.append({'relative_path':name,'origin':origin,**record(dest)})
    (OVERLAY/'Cargo.toml').write_bytes(cargo_bytes)
inputs.append({'relative_path':'Cargo.toml','origin':'frozen-source17-archive',**record(OVERLAY/'Cargo.toml')})
artifact_log=QUAL/'release-build.stdout.log'
rows=[]
for line in artifact_log.read_text().splitlines():
    try:r=json.loads(line)
    except json.JSONDecodeError:continue
    if r.get('reason')=='compiler-artifact':rows.append(r)
libs=[r for r in rows if r['target']['name']=='aegis' and r['target']['kind']==['lib']]
assert len(libs)==1
lib_rlib=Path(next(f for f in libs[0]['filenames'] if f.endswith('.rlib')))
lib_fingerprint=lib_rlib.parent.parent/'fingerprint/lib-aegis.json'
fingerprint=json.loads(lib_fingerprint.read_text())
expected={r[1]:r[3] for r in fingerprint['deps']}
externs={}
for dep in cargo['dependencies']:
    name=dep.replace('-','_');candidates=[]
    for r in rows:
        if r['target']['name']!=name:continue
        for f in r['filenames']:
            if not f.endswith('.rlib'):continue
            p=Path(f);fp=p.parent.parent/'fingerprint'/('lib-'+name)
            if int.from_bytes(bytes.fromhex(fp.read_text().strip()),'little')==expected[name]:candidates.append((p,fp))
    assert len(candidates)==1,(name,candidates)
    p,fp=candidates[0];externs[name]={**record(p),'cargo_dependency_fingerprint':expected[name],'fingerprint_file':record(fp)}
all_artifacts=sorted({Path(f) for r in rows for f in r['filenames'] if f.endswith(('.rlib','.so','.rmeta')) and r['target']['name']!='aegis'})
search_paths=sorted({p.parent for p in all_artifacts})
compiler=BASE/'runtime/rust/bin/rustc'
command=[str(compiler),'--edition=2021','--crate-name','aegis','--crate-type','lib','--emit=metadata','-C','opt-level=s','-C','panic=abort','-C','debug-assertions=off','-C','overflow-checks=off',str(OVERLAY/'src/lib.rs'),'-o',str(OUT/'product-draft.rmeta')]
for name,r in sorted(externs.items()):command+=['--extern',name+'='+r['path']]
for p in search_paths:command+=['-L','dependency='+str(p)]
environment=json.loads((QUAL/'source-results.json').read_text())['environment']
environment.update({'CARGO_PKG_VERSION':cargo['package']['version'],'CARGO_PKG_NAME':cargo['package']['name'],'CARGO_MANIFEST_DIR':str(OVERLAY),'CARGO_CRATE_NAME':'aegis'})
input_receipt={'scope':'Metadata-only product-library typecheck; no linking, dependency compilation, test execution or qualification claim. Explicit diagnostic rustc argv is reconstructed from recorded release profile and exact Cargo dependency fingerprint/artifact records; historical Cargo rustc argv was not retained.','command':command,'environment':environment,'cwd':str(OVERLAY),'timeout_seconds':60,'compiler':record(compiler),'source_manifest':record(manifest_path),'source_archive':record(archive),'cargo_release_artifact_log':record(artifact_log),'cargo_library_fingerprint':record(lib_fingerprint),'overlay_inputs':inputs,'direct_externs':externs,'available_dependency_artifacts':[record(p) for p in all_artifacts],'canonical_source_written':False}
save('INPUTS.json',input_receipt)
started=time.monotonic()
with (OUT/'rustc.stdout.log').open('wb') as stdout,(OUT/'rustc.stderr.log').open('wb') as stderr:
    try:
        completed=subprocess.run(command,cwd=OVERLAY,env=environment,stdout=stdout,stderr=stderr,timeout=60)
        code=completed.returncode;timed_out=False
    except subprocess.TimeoutExpired:
        code=None;timed_out=True
changed_inputs=[r['relative_path'] for r in inputs if sha(Path(r['path']))!=r['sha256']]
changed_deps=[r['path'] for r in input_receipt['available_dependency_artifacts'] if sha(Path(r['path']))!=r['sha256']]
result={'status':'PASS' if code==0 and not changed_inputs and not changed_deps else 'FAIL','metadata_typecheck_only':True,'exit_code':code,'timed_out':timed_out,'seconds':round(time.monotonic()-started,3),'source_overlay_changed_paths':changed_inputs,'dependency_artifacts_changed_paths':changed_deps,'stdout':record(OUT/'rustc.stdout.log'),'stderr':record(OUT/'rustc.stderr.log'),'metadata':record(OUT/'product-draft.rmeta') if (OUT/'product-draft.rmeta').exists() else None,'canonical_source_written':False,'tests_executed':False,'linked_executable':False,'inputs_receipt':record(OUT/'INPUTS.json')}
save('RESULT.json',result)
print(json.dumps(result,indent=2))
raise SystemExit(0 if result['status']=='PASS' else 1)
