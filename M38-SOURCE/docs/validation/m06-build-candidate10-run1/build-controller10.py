#!/usr/bin/env python3
"""Preserve a release controller while unrelated native diagnostics are edited."""
from pathlib import Path
import hashlib,importlib.util,io,json,os,shutil,sys,tarfile
ROOT=Path('/workspace/scratch/3f2eeb6a9ba3/aegis-work/aegis-network-os')
OUT=Path('/workspace/scratch/3f2eeb6a9ba3/aegis-validation-resumed/m06-candidate10-build-run1')
SPEC=importlib.util.spec_from_file_location('qualified_build',ROOT/'scripts/qualify-source.py')
Q=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(Q)
CARGO=Path('/workspace/scratch/3f2eeb6a9ba3/aegis-tools/rust/bin/cargo')

def inputs():
    paths=[ROOT/'Cargo.toml',ROOT/'Cargo.lock']
    for optional in ['build.rs','.cargo/config','.cargo/config.toml','rust-toolchain','rust-toolchain.toml']:
        if (ROOT/optional).exists():paths.append(ROOT/optional)
    for tree in ['src','web','config']:
        for p in (ROOT/tree).rglob('*'):
            if p.is_file():paths.append(p)
    return [{'path':str(p.relative_to(ROOT)),**Q.file_record(p)} for p in sorted(set(paths))]

if OUT.exists():raise SystemExit('Refusing to overwrite a preserved candidate build')
OUT.mkdir(parents=True)
env={key:value for key in Q.SAFE_ENV if (value:=os.environ.get(key)) is not None}
env.update(PATH=str(CARGO.parent)+os.pathsep+env.get('PATH','/usr/bin:/bin'),CARGO_HOME='/workspace/scratch/3f2eeb6a9ba3/aegis-tools/cargo-home',TMPDIR='/tmp',CARGO_BUILD_JOBS='1',CARGO_INCREMENTAL='0',CARGO_TERM_COLOR='never',RUSTC=str(CARGO.with_name('rustc')),RUSTDOC=str(CARGO.with_name('rustdoc')),LC_ALL='C',LANG='C')
before=inputs();configs=Q.external_configs(ROOT,env)
report={'schema_version':1,'candidate':10,'scope':'Release build bound to unchanged Cargo/Rust/web/config inputs; native diagnostics and the complete source/DOM suites are separate gates','status':'INCOMPLETE','started_at':Q.utc(),'inputs':before,'external_cargo_configs':configs,'commands':[]}
Q.write_json(OUT/'INPUT-MANIFEST.json',{'inputs':before,'external_cargo_configs':configs})
shutil.copyfile(__file__,OUT/'build-controller10.py')
shutil.copyfile(ROOT/'scripts/qualify-source.py',OUT/'qualify-source-as-used.py')
with tarfile.open(OUT/'production-inputs.tar.gz','w:gz') as archive:
    for row in before:
        data,_=Q.regular_bytes(ROOT/row['path']);assert hashlib.sha256(data).hexdigest()==row['sha256']
        member=tarfile.TarInfo(row['path']);member.size=len(data);member.mode=row['mode'];member.mtime=0;archive.addfile(member,io.BytesIO(data))
try:
    report['toolchain']={}
    for name in ['cargo','rustc','rustdoc']:
        executable=CARGO.with_name(name)
        result=Q.run_command([str(executable),'--version','--verbose'],ROOT,env,OUT,name+'-version',30);report['commands'].append(result);Q.require_success(result)
        report['toolchain'][name]={'path':str(executable),**Q.file_record(executable),'version':(OUT/result['stdout']['path']).read_text()}
    result=Q.run_command([str(CARGO),'build','--locked','--offline','--release','--bin','aegis','--message-format=json'],ROOT,env,OUT,'release-build',1800)
    report['commands'].append(result);Q.require_success(result)
    artifacts=Q.cargo_artifacts((OUT/result['stdout']['path']).read_text(),ROOT/'Cargo.toml',False)
    executable=Path(artifacts['bin:aegis']['executable'])
    after=inputs();changed=Q.changed_inputs(before,after)
    if changed or configs!=Q.external_configs(ROOT,env):raise RuntimeError('Production input drift: '+str(changed))
    report['controller']=Q.preserve_binary(executable,OUT/'bin/aegis')
    result=Q.run_command([str(OUT/'bin/aegis'),'--version'],ROOT,env,OUT,'controller-version',30);report['commands'].append(result);Q.require_success(result)
    report['controller']['version_output']=(OUT/result['stdout']['path']).read_text().strip()
    report['production_inputs_unchanged']=True;report['status']='BUILT'
except Exception as error:
    report['status']='FAIL';report['error']=str(error)
finally:
    report['finished_at']=Q.utc();report['final_changed_paths']=Q.changed_inputs(before,inputs())
    report['external_configs_unchanged']=configs==Q.external_configs(ROOT,env)
    if report['final_changed_paths'] or not report['external_configs_unchanged']:report['status']='FAIL'
    report['production_archive']=Q.file_record(OUT/'production-inputs.tar.gz')
    report['build_helper']=Q.file_record(OUT/'build-controller10.py')
    report['shared_helper']=Q.file_record(OUT/'qualify-source-as-used.py')
    Q.write_json(OUT/'BUILD-MANIFEST.json',report)
print(json.dumps({k:report.get(k) for k in ['status','controller','production_inputs_unchanged','final_changed_paths','error']}),flush=True)
sys.exit(0 if report['status']=='BUILT' else 1)
