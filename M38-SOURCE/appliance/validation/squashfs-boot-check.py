#!/usr/bin/env python3
"""Verify the running read-only root through an authenticated disposable guest.

No serial console, writable guest disk, host mount or host network mutation is
used. This gate proves live boot/root behavior, not installation persistence.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tool-root', type=Path, required=True)
    parser.add_argument('--iso', type=Path, required=True)
    parser.add_argument('--rootfs', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--firmware', choices=['bios','uefi'], default='bios')
    args = parser.parse_args()
    if args.output.exists(): parser.error('The output report must be new')
    boot = load('aegis_squash_boot', HERE/'boot-check.py')
    origin = load('aegis_squash_console', HERE/'origin-boot-check.py')
    tool = args.tool_root.resolve()
    env = dict(os.environ, LD_LIBRARY_PATH=str(tool/'usr/lib/x86_64-linux-gnu'), OMP_THREAD_LIMIT='1')
    frozen = {'iso_sha256':sha(args.iso), 'rootfs_sha256':sha(args.rootfs),
              'harness_sha256':sha(Path(__file__)), 'firmware':args.firmware}
    report = {'schema_version':1,'inputs':frozen,'checks':[], 'passed':False,
              'scope':'Authenticated live read-only root; no disk installation or persistence',
              'serial_device':False,'writable_guest_disk':False,'host_network_changes':False}
    def check(value, name):
        report['checks'].append({'test':name,'passed':bool(value)})
        print(('PASS: ' if value else 'FAIL: ')+name,flush=True)
        if not value: raise RuntimeError(name)
    with tempfile.TemporaryDirectory(prefix='aegis-squashfs-guest-') as temporary:
        temporary=Path(temporary)
        qmp_port=boot.free_port()
        command=[str(tool/'usr/bin/qemu-system-x86_64'),'-L',str(tool/'usr/share/qemu'),
                 '-machine','pc' if args.firmware=='bios' else 'q35','-cpu','max','-accel','tcg,thread=single','-m','1024','-smp','1',
                 '-vga','none','-device','VGA,romfile='+str(tool/'usr/share/seabios/vgabios-stdvga.bin'),
                 '-display','none','-serial','none','-monitor','none','-no-reboot','-no-shutdown',
                 '-qmp',f'tcp:127.0.0.1:{qmp_port},server=on,wait=off','-boot','d','-cdrom',str(args.iso.resolve()),
                 '-net','none']
        if args.firmware == 'bios':
            command += ['-bios',str(tool/'usr/share/seabios/bios-256k.bin')]
        else:
            variables=temporary/'variables.fd'
            shutil.copyfile(tool/'usr/share/OVMF/OVMF_VARS_4M.fd',variables)
            command += ['-drive','if=pflash,format=raw,readonly=on,file='+str(tool/'usr/share/OVMF/OVMF_CODE_4M.fd'),
                        '-drive','if=pflash,format=raw,file='+str(variables)]
        process=qmp=vga=None
        try:
            with (temporary/'qemu.stderr').open('wb') as error:
                process=subprocess.Popen(command,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=error)
            qmp=boot.Qmp(qmp_port,process); vga=boot.Vga(qmp,temporary)
            vga.wait(lambda value: bool(re.search(r'login\s*:',value,re.I)), 'immutable-root VGA login',timeout=240,visible=args.firmware=='uefi')
            check(bool(re.search(r'login\s*:',vga.visible_ocr(),re.I)), 'Unattended immutable-root boot reaches the visible VGA login')
            vga.type('admin\n')
            vga.wait(lambda value:'Password:' in value,'administrator password prompt',timeout=60,visible=True)
            time.sleep(.5)
            for character in 'aegis\n':
                vga.type(character); time.sleep(.06)
            vga.wait(lambda value:('authenticated administrator console' in value if args.firmware=='uefi' else 'aegis#' in value),
                     'authenticated administrator shell',timeout=90,visible=args.firmware=='uefi')
            def probe(command, frame):
                if args.firmware=='bios':
                    return origin.framed_probe(vga,command,timeout=60)
                # OVMF uses the GOP framebuffer, with no VGA text aperture.
                # Emit only short categorical fields in a visibly framed line.
                begin,end='AEGISPROBEBEGIN'+frame,'AEGISPROBEEND'+frame
                labels={'root_type':'fstype','root_ro':'ro','write_rejected':'denied',
                        'runtime_writable':'AAA','state_writable':'BBB','persistent_overlay':'CCC'}
                for original,short in labels.items():
                    command=command.replace(original+'=',short+'=')
                vga.type("printf '\\nAEGISPROBE%s"+frame+"\\n' BEGIN; "+command+"; printf '\\nAEGISPROBE%s"+frame+"\\n' END\n")
                until=time.monotonic()+60
                while time.monotonic()<until:
                    screen=''.join(vga.visible_ocr().split())
                    if begin in screen and end in screen.split(begin,1)[1]:
                        value=screen.split(begin,1)[1].split(end,1)[0].replace(':',';')
                        observed=dict(item.split('=',1) for item in value.split(';') if item)
                        return {next((original for original,short in labels.items() if short==key),key):value
                                for key,value in observed.items()}
                    time.sleep(.3)
                raise RuntimeError('Framed UEFI framebuffer observation did not complete')
            observed=probe(
                "printf 'root_type='; awk '$2==\"/\" {printf \"%s\",$3}' /proc/mounts; "
                "printf ';root_ro='; awk '$2==\"/\" && $4 ~ /(^|,)ro(,|$)/ {printf 1}' /proc/mounts; "
                "printf ';write_rejected='; if touch /aegis-root-write-probe 2>/dev/null; then rm /aegis-root-write-probe; printf 0; else printf 1; fi; "
                "printf ';digest='; if [ \"$(cat /run/aegis/rootfs.sha256)\" = '"+frozen['rootfs_sha256']+"' ]; then printf 1; else printf 0; fi; printf ';'",'A')
            report['observations']=observed
            check(observed.get('root_type')=='squashfs','Running root is actually SquashFS')
            check(observed.get('root_ro')=='1','Running root is mounted read-only')
            check(observed.get('write_rejected')=='1','A write to the OS root is rejected by the filesystem')
            check(observed.get('digest')=='1','The early-boot verified root digest matches the tested payload')
            mutable=probe(
                "printf 'runtime_writable='; if touch /run/aegis/root-runtime-probe; then rm /run/aegis/root-runtime-probe; printf 1; else printf 0; fi; "
                "printf ';state_writable='; if touch /var/lib/aegis/root-state-probe; then rm /var/lib/aegis/root-state-probe; printf 1; else printf 0; fi; "
                "printf ';persistent_overlay='; awk 'BEGIN {n=0} $3==\"overlay\" {n++} END {printf \"%d\",n}' /proc/mounts; printf ';'",'B')
            report['mutable_paths']=mutable
            check(mutable.get('runtime_writable')=='1' and mutable.get('state_writable')=='1','Explicit runtime and live-state mounts remain writable')
            check(mutable.get('persistent_overlay')=='0','No mutable overlay masks the OS root')
            check(sha(args.iso)==frozen['iso_sha256'] and sha(args.rootfs)==frozen['rootfs_sha256'],'Image inputs remain unchanged')
            report['passed']=True
        except Exception as error:
            report['failure']=str(error)
            if vga:
                try: report['console_diagnostic']=boot.sanitized(vga.visible_ocr(), ['aegis'])[-6000:]
                except Exception: pass
            raise
        finally:
            if qmp:
                try:qmp.call('quit')
                except Exception:pass
                qmp.close()
            if process:
                try:process.wait(timeout=10)
                except subprocess.TimeoutExpired:process.kill();process.wait()
            args.output.parent.mkdir(parents=True,exist_ok=True)
            args.output.write_text(json.dumps(report,indent=2)+'\n')


if __name__=='__main__':
    main()
