import os, json, time, hashlib, subprocess, signal
from pathlib import Path
out=Path('/tmp/aegis-utm-proc-identity-probe');out.mkdir(mode=0o700,exist_ok=True)
boot=Path('/proc/sys/kernel/random/boot_id').read_text()
def identity(pid):
    root=Path('/proc')/str(pid)
    stat=(root/'stat').read_text().rsplit(') ',1)[1].split()
    status=(root/'status').read_text()
    uid=int(next(l for l in status.splitlines() if l.startswith('Uid:')).split()[2])
    netns=(root/'ns/net').stat().st_ino
    args=(root/'cmdline').read_bytes()
    boot_now=Path('/proc/sys/kernel/random/boot_id').read_text()
    exe=os.readlink(root/'exe')
    return {'pid':pid,'start_time':int(stat[19]),'session':int(stat[3]),'uid':uid,'netns':netns,'args_sha256':hashlib.sha256(args).hexdigest(),'argv':args.replace(b'\0',b' ').decode(errors='replace'),'boot':boot_now,'exe':exe}
def same(a,b):return {k:v for k,v in a.items() if k!='argv'}=={k:v for k,v in b.items() if k!='argv'}
fail=[];trials=0;start=time.monotonic()
for i in range(500):
    if time.monotonic()-start>30:break
    p=subprocess.Popen(['/bin/sh','-c','sleep 30 & printf "%s\\n" "$!"; wait'],stdout=subprocess.PIPE,start_new_session=True)
    fd=None
    try:
        leader=identity(p.pid)
        h=int(p.stdout.readline());p.stdout.close()
        fd=os.pidfd_open(h,0)
        end=time.monotonic()+2
        while True:
            try:
                helper=identity(h)
                if helper['exe']!=leader['exe']:break
            except FileNotFoundError:pass
            if time.monotonic()>end:raise RuntimeError('helper readiness timeout')
            time.sleep(.005)
        p.kill();p.wait(timeout=2)
        try:
            after=identity(h)
            if not same(helper,after):fail.append({'trial':i,'before':helper,'after':after})
        except Exception as e:fail.append({'trial':i,'before':helper,'after_error':repr(e)})
        trials+=1
    finally:
        if p.poll() is None:p.kill();p.wait(timeout=2)
        if fd is not None:
            try:signal.pidfd_send_signal(fd,signal.SIGKILL)
            except ProcessLookupError:pass
            os.close(fd)
    if fail:break
r={'kind':'bounded-exact-read-order-own-child-probe','trials':trials,'duration_seconds':time.monotonic()-start,'source_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'mismatches':fail}
(out/'RESULTS.json').write_text(json.dumps(r,indent=2)+'\n');print(json.dumps(r,indent=2))
