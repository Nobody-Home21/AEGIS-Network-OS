#!/usr/bin/env python3
"""One explicitly authorized disposable transport diagnosis; no product edits."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time
from types import SimpleNamespace

BASE = Path('/workspace/scratch/b970c68c70bb')
REPO = BASE / 'aegis-checkpoint15/aegis-network-os'
TOOLS = BASE / 'runtime/tools'
SOURCE = BASE / 'qualification17'
IMAGE = BASE / 'engineering12'
MEDIA = BASE / 'control-repro17-long-media'
INPUT = BASE / 'control-repro17-long-inputs'
OUTPUT = BASE / 'control-repro17-long-guest'
SOURCE_SHA = '0ecb3b335298aa91eea57058d3e356a17d7b1103692f1faa86028b8f79e53ee9'
CONTROLLER_SHA = '5b8d4b2f9fa260aaa5370ebd6ede296154dd7b206a0c2982068264a913cc6dd6'
IMAGE_SHA = '0efa3a363ea947534d6b6a2cc2821d9cb6d99e6f221216782a9d77eb51afeacf'
MEDIA_SHA = '3607c9b136dfe9c285f7090c9b3073b946496b85540e2a0cd7883ed0deaba28a'
GUARD_SHA = '0ff928e416f9465f0b012192ab5685cd6680cfec22174c6cd3de5c5e1bd6d023'

def identity(path):
    before = path.stat()
    if not stat.S_ISREG(before.st_mode):
        raise RuntimeError('Nonordinary bound input: ' + str(path))
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    after = path.stat()
    if (before.st_dev,before.st_ino,before.st_size,before.st_mode,before.st_mtime_ns) != (
            after.st_dev,after.st_ino,after.st_size,after.st_mode,after.st_mtime_ns):
        raise RuntimeError('Input changed during readback: ' + str(path))
    result = {'bytes':before.st_size,'mode':oct(stat.S_IMODE(before.st_mode)),'sha256':digest}
    if path.is_symlink():
        result.update(symlink_target=os.readlink(path), resolved=str(path.resolve(strict=True)))
    return result

def inputs():
    guard_path = REPO / 'docs/validation/m06-continuation16/run-installer-optical-current-dataset.py'
    assert identity(guard_path)['sha256'] == GUARD_SHA
    spec=importlib.util.spec_from_file_location('qualified_control_repro_guard',guard_path)
    guard=importlib.util.module_from_spec(spec); spec.loader.exec_module(guard)
    validator,frozen,results=guard.complete_source(SOURCE,SOURCE_SHA,CONTROLLER_SHA)
    args=SimpleNamespace(source_manifest_sha256=SOURCE_SHA,controller_sha256=CONTROLLER_SHA,
        image_manifest_sha256=IMAGE_SHA,tool_root=TOOLS,
        previous_iso=BASE/'recovered/aegis-0.6-engineering-candidate10.iso')
    guard.verify_image(IMAGE,SOURCE,args,validator,frozen,results)
    assert identity(MEDIA/'diagnostic.iso')['sha256'] == MEDIA_SHA
    assert json.loads((MEDIA/'READBACK.json').read_text())['result'] == 'PASS'
    names=[SOURCE/'frozen-inputs.json', SOURCE/'source-results.json', SOURCE/'controller.json',
        SOURCE/'bin/aegis',IMAGE/'IMAGE-MANIFEST.json',IMAGE/'aegis-validation-x86_64-bios.iso',
        MEDIA/'diagnostic.iso',MEDIA/'diagnostic.manifest.json',MEDIA/'READBACK.json',
        INPUT/'BINDINGS.json',INPUT/'run.sh',Path(__file__),guard_path,
        BASE/'runtime/control-starvation-long-repro17/reproduce',
        BASE/'runtime/control-starvation-long-repro17/reproduce.rs',
        Path(sys.executable).resolve(),Path(shutil.which('tesseract')).resolve()]
    for row in frozen['inputs']:
        names.append(REPO/row['path'])
    for name in ['usr/bin/qemu-system-x86_64','usr/bin/xorriso']:
        names.append(TOOLS/name)
    for name in ['usr/lib/x86_64-linux-gnu','usr/lib/qemu','usr/share/qemu','usr/share/seabios']:
        directory=TOOLS/name
        if directory.exists():
            names.extend(path for path in directory.rglob('*') if path.is_file())
    from PIL import Image as PILImage
    import PIL._imaging
    names += [Path(PILImage.__file__),Path(PIL._imaging.__file__)]
    for path in Path('/usr/share/tesseract-ocr').glob('*/tessdata/*.traineddata'):
        names.append(path)
    return {str(path):identity(path) for path in sorted(set(names))}

def main():
    before=inputs()
    OUTPUT.mkdir(mode=0o700)
    (OUTPUT/'INPUT-BINDINGS.json').write_text(json.dumps({'schema_version':1,
        'scope':'explicitly authorized one disposable lab transport diagnosis',
        'registered_qualification_case':False,'product_runtime_pass_claimed':False,
        'private_credentials_read_or_included':False,'inputs':before},indent=2)+'\n')
    command=[sys.executable,'-B',str(REPO/'appliance/validation/native-engine-guest-check.py'),
        '--tool-root',str(TOOLS),'--iso',str(IMAGE/'aegis-validation-x86_64-bios.iso'),
        '--fixture-iso',str(MEDIA/'diagnostic.iso'),'--output',str(OUTPUT/'diagnosis.json'),
        '--memory-mib','4096','--timeout','600','--isolated-nics','--fixture-script','run.sh']
    (OUTPUT/'COMMAND.json').write_text(json.dumps({'command':command},indent=2)+'\n')
    started=time.monotonic(); failure=None
    with (OUTPUT/'harness.log').open('xb') as stream:
        result=subprocess.run(command,cwd=REPO,stdin=subprocess.DEVNULL,stdout=stream,
            stderr=subprocess.STDOUT,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',
                OMP_THREAD_LIMIT='1',LC_ALL='C',TZ='UTC'))
    unchanged=False
    try:
        unchanged=inputs()==before
    except Exception as error:
        failure=str(error)
    receipt={'result':'DIAGNOSTIC_COMPLETED' if result.returncode==0 and unchanged else 'DIAGNOSTIC_FAILED',
        'exit_code':result.returncode,'seconds':round(time.monotonic()-started,3),
        'all_bound_inputs_unchanged':unchanged,'failure':failure,
        'harness_log':identity(OUTPUT/'harness.log'),
        'registered_qualification_case':False,'product_runtime_pass_claimed':False,
        'production_or_QA_private_credentials_read':False}
    if (OUTPUT/'diagnosis.json').is_file():
        receipt['diagnosis_report']=identity(OUTPUT/'diagnosis.json')
    (OUTPUT/'RESULT.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print(json.dumps(receipt,indent=2),flush=True)
    print((OUTPUT/'harness.log').read_text()[-5000:],flush=True)
    raise SystemExit(0 if result.returncode==0 and unchanged else 1)

if __name__=='__main__':
    main()
