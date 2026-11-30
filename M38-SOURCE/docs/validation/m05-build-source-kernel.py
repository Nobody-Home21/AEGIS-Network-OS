#!/usr/bin/env python3
import datetime,hashlib,json,os,pathlib,shutil,subprocess,time
root=pathlib.Path(__file__).resolve().parent
project=root.parent.parent/'aegis-network-os'
src=root/'linux-6.12.117'
build=root/'source-kernel-build/linux-6.12.117-aegis05'
install=root/'source-kernel-install'
tool=root/'debian-root'
base=project/'docs/validation/source-kernel.config'
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
assert digest(base)=='b4177b72f69742872a8328105d12b45df52eab45c8eb8667fbb621ca289003f2'
assert digest(root/'downloads/linux-6.12.117.tar.xz')=='74e99aa5e60e242e0a165fed8cb2ea0d054bf7a401f01861d403d75733456613'
build.mkdir(parents=True,exist_ok=True)
if not (build/'.config').exists(): shutil.copyfile(base,build/'.config')
env=dict(os.environ)
env.update(PATH=str(tool/'usr/bin')+':'+str(tool/'usr/sbin')+':'+env['PATH'],
 LD_LIBRARY_PATH=str(tool/'usr/lib/x86_64-linux-gnu'),
 BISON_PKGDATADIR=str(tool/'usr/share/bison'), M4=str(tool/'usr/bin/m4'),
 PKG_CONFIG_PATH=str(tool/'usr/lib/x86_64-linux-gnu/pkgconfig'),
 PKG_CONFIG_SYSROOT_DIR=str(tool),
 KBUILD_BUILD_USER='aegis',KBUILD_BUILD_HOST='aegis-core-0.5',
 KBUILD_BUILD_TIMESTAMP='Wed Nov 25 00:00:00 UTC 2026',KBUILD_BUILD_VERSION='1',
 SOURCE_DATE_EPOCH='1795564800')
log=root/'source-kernel-build.log'
def run(cmd):
 with log.open('a') as out:
  out.write('\nCOMMAND '+repr([str(x) for x in cmd])+'\n');out.flush()
  subprocess.run([str(x) for x in cmd],cwd=src,env=env,stdout=out,stderr=subprocess.STDOUT,check=True)
start=time.monotonic()
run([src/'scripts/config','--file',build/'.config','--enable','BRIDGE_VLAN_FILTERING','--enable','NF_TABLES_BRIDGE','--enable','NFT_BRIDGE_META','--set-str','LOCALVERSION','-aegis05'])
run(['make','O='+str(build),'olddefconfig'])
def values(p):
 d={}
 for l in p.read_text().splitlines():
  if l.startswith('CONFIG_'):
   k,v=l.split('=',1);d[k]=v
  elif l.startswith('# CONFIG_') and l.endswith(' is not set'): d[l[2:-11]]='n'
 return d
before,after=values(base),values(build/'.config')
differences=[{'symbol':k,'before':before.get(k,'absent'),'after':after.get(k,'absent')} for k in sorted(set(before)|set(after)) if before.get(k)!=after.get(k)]
(root/'source-kernel-config-diff.json').write_text(json.dumps(differences,indent=2)+'\n')
run(['python3',project/'appliance/buildroot/board/x86_64/verify-kernel-config.py','--build-dir',build.parent,'--fragment',project/'appliance/buildroot/board/x86_64/linux.fragment','--output',root/'source-kernel-config-qualification.json'])
print(json.dumps({'phase':'configuration-qualified','config_sha256':digest(build/'.config'),'differences':differences}),flush=True)
run(['make','O='+str(build),'-j4','bzImage','modules'])
print(json.dumps({'phase':'kernel-and-all-selected-modules-built'}),flush=True)
run(['make','O='+str(build),'INSTALL_MOD_PATH='+str(install),'DEPMOD='+str(tool/'usr/sbin/depmod'),'modules_install'])
version=(build/'include/config/kernel.release').read_text().strip()
assert version=='6.12.117-aegis05',version
module_root=install/'lib/modules'/version
for name in ['build','source']:
 p=module_root/name
 if p.is_symlink(): p.unlink()
modules=[]
for p in sorted(module_root.rglob('*')):
 if p.is_file():
  assert not p.is_symlink(),p
  if p.suffix=='.ko': assert ('vermagic='+version+' ').encode() in p.read_bytes(),p
  modules.append({'path':p.relative_to(module_root).as_posix(),'bytes':p.stat().st_size,'sha256':digest(p)})
report={'schema_version':1,'kind':'source-kernel-and-full-module-rebuild','kernel_version':version,
 'kernel_source_url':'https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.117.tar.xz',
 'kernel_source_sha256':digest(root/'downloads/linux-6.12.117.tar.xz'),'source_patches':[],
 'base_config_sha256':digest(base),'configuration_sha256':digest(build/'.config'),
 'configuration_changes':differences,'kernel_sha256':digest(build/'arch/x86/boot/bzImage'),
 'kernel_bytes':(build/'arch/x86/boot/bzImage').stat().st_size,
 'compiler':subprocess.check_output(['/usr/bin/gcc','--version'],text=True).splitlines()[0],
 'compiler_deviation':{'previous':'Buildroot 2026.08.2 GCC 15.3.0','current':'Debian host GCC 14.2.0-19','reason':'Original Buildroot toolchain is not retained; rebuilt kernel and ALL selected loadable modules together under a distinct ABI release.'},
 'builder_sha256':digest(pathlib.Path(__file__)),'source_date_epoch':env['SOURCE_DATE_EPOCH'],
 'build_identity':{k:env[k] for k in ['KBUILD_BUILD_USER','KBUILD_BUILD_HOST','KBUILD_BUILD_TIMESTAMP','KBUILD_BUILD_VERSION']},
 'modules':modules,'all_selected_loadable_modules_rebuilt':True,
 'old_module_tree_reuse_permitted':False,'runtime_qualified':False,'elapsed_seconds':round(time.monotonic()-start,2)}
(root/'source-kernel-build-provenance.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps({'phase':'completed','kernel_version':version,'kernel_sha256':report['kernel_sha256'],'module_files':len(modules),'elapsed_seconds':report['elapsed_seconds']}),flush=True)
