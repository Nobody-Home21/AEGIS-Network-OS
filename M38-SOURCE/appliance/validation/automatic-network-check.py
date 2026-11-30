#!/usr/bin/env python3
"""Real unattended network checks in disposable QEMU guests.

The product VM always uses its default ISO entry with no keyboard input and no
serial device. A separate, explicitly test-only client VM supplies a static LAN
peer for no-DHCP fallback scenarios. Both use unprivileged QEMU network backends;
no host bridge, TAP, route or firewall operation is performed.
"""
import argparse
import copy
import gzip
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import tempfile
import time

source=Path(__file__).with_name('boot-check.py')
spec=importlib.util.spec_from_file_location('aegis_vga',source)
vga_module=importlib.util.module_from_spec(spec);spec.loader.exec_module(vga_module)
Qmp,Vga,free_port=vga_module.Qmp,vga_module.Vga,vga_module.free_port


class Web:
    def __init__(self,port,address):self.port=port;self.address=address;self.token=None
    def request(self,path,method='GET',body=None,auth=True):
        # Bootstrap trust is scoped to this isolated disposable VM. The same
        # certificate then must validate the actual DHCP/static IP SAN.
        raw=socket.create_connection(('127.0.0.1',self.port),timeout=3)
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);context.check_hostname=False;context.verify_mode=ssl.CERT_NONE
        with context.wrap_socket(raw,server_hostname=self.address) as initial:
            certificate=initial.getpeercert(binary_form=True)
        context=ssl.create_default_context(cadata=ssl.DER_cert_to_PEM_cert(certificate))
        raw=socket.create_connection(('127.0.0.1',self.port),timeout=3)
        with context.wrap_socket(raw,server_hostname=self.address) as connection:
            payload=json.dumps(body).encode() if body is not None else b''
            headers=f'Host: {self.address}:8443\r\nConnection: close\r\n'
            if auth and self.token:headers+='Authorization: Bearer '+self.token+'\r\n'
            if body is not None:headers+=f'Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n'
            connection.sendall(f'{method} {path} HTTP/1.1\r\n{headers}\r\n'.encode()+payload)
            response=http.client.HTTPResponse(connection);response.begin()
            return response.status,response.read()
    def login(self):
        status,body=self.request('/api/auth/login','POST',{'username':'admin','password':'aegis'},auth=False)
        if status!=200:raise RuntimeError('Administrator login did not succeed: '+str(status))
        value=json.loads(body);self.token=value['token'];return value
    def json(self,path,method='GET',body=None):
        status,data=self.request(path,method,body)
        if status==401 and self.token:
            self.login();status,data=self.request(path,method,body)
        if status!=200:raise RuntimeError(f'API {path} returned {status}: '+data.decode(errors='replace')[:200])
        return json.loads(data)


def wait_for(callback,label,timeout=120):
    deadline=time.monotonic()+timeout;last=None
    while time.monotonic()<deadline:
        try:
            value=callback()
            if value:return value
        except (OSError,ssl.SSLError,http.client.HTTPException,RuntimeError,ValueError) as error:last=str(error)
        time.sleep(.5)
    raise RuntimeError(f'Timed out: {label}'+(f'; {last}' if last else ''))


def no_web(port,address):
    try:
        raw=socket.create_connection(('127.0.0.1',port),timeout=2)
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);context.check_hostname=False;context.verify_mode=ssl.CERT_NONE
        with context.wrap_socket(raw,server_hostname=address):return False
    except (OSError,ssl.SSLError):return True


def cpio_record(stream,name,mode,data=b'',inode=1,major=0,minor=0):
    encoded=name.encode()+b'\0';values=[inode,mode,0,0,1,0,len(data),0,0,major,minor,len(encoded),0]
    header=b'070701'+b''.join(f'{v:08x}'.encode() for v in values)
    stream.write(header+encoded);stream.write(b'\0'*((-len(header)-len(encoded))%4))
    stream.write(data);stream.write(b'\0'*((-len(data))%4))


CLIENT_INIT=r'''#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs -o mode=0755 tmpfs /run
exec </dev/console >/dev/console 2>&1
umask 077
mkdir -p /run/private /run/report
for module in virtio_pci virtio_net; do modprobe "$module"; done
/usr/sbin/ip link set lo up
/usr/sbin/ip address add 192.168.0.2/24 dev eth0
/usr/sbin/ip link set eth0 up
/usr/sbin/ip address add 192.168.200.10/24 dev eth1
/usr/sbin/ip link set eth1 up
busybox httpd -p 18081 -h /run/report
(
set -eu
ready=0
for attempt in $(seq 1 120); do
    if curl --insecure --silent --fail --max-time 2 https://192.168.0.1:8443/healthz >/run/private/health; then ready=1;break;fi
    sleep 1
done
[ "$ready" = 1 ]
openssl s_client -connect 192.168.0.1:8443 -servername 192.168.0.1 -showcerts </dev/null 2>/dev/null | openssl x509 -out /run/private/ca.pem
code=$(curl --silent --max-time 3 --cacert /run/private/ca.pem -o /run/private/page -w '%{http_code}' https://192.168.0.1:8443/)
printf '%s\n' "$code" >/run/report/page-code
[ "$code" = 200 ]
code=$(curl --silent --max-time 3 --cacert /run/private/ca.pem -o /run/private/unauth -w '%{http_code}' https://192.168.0.1:8443/api/status)
printf '%s\n' "$code" >/run/report/unauth-code
[ "$code" = 401 ]
curl --silent --fail --max-time 5 --cacert /run/private/ca.pem -H 'Content-Type: application/json' --data '{"username":"admin","password":"aegis"}' https://192.168.0.1:8443/api/auth/login >/run/private/login
credential=$(sed -n 's/.*"token":"\([0-9a-f]*\)".*/\1/p' /run/private/login)
[ "${#credential}" = 64 ]
printf 'Authorization: Bearer %s\n' "$credential" >/run/private/auth.header
for resource in status policy network; do
    curl --silent --fail --max-time 5 --cacert /run/private/ca.pem -H @/run/private/auth.header "https://192.168.0.1:8443/api/$resource" >"/run/report/$resource.json"
done
printf 'PASS\n' >/run/report/result
) >/run/report/log 2>&1
[ -f /run/report/result ] || printf 'FAIL\n' >/run/report/result
while :; do sleep 60; done
'''


def client_image(root,destination,init_script=CLIENT_INIT):
    with destination.open('wb') as raw,gzip.GzipFile(filename='',mode='wb',fileobj=raw,mtime=0,compresslevel=1) as stream:
        for inode,path in enumerate(sorted(root.rglob('*')),1):
            name=str(path.relative_to(root));meta=path.lstat()
            data=os.readlink(path).encode() if path.is_symlink() else path.read_bytes() if path.is_file() else b''
            mode=meta.st_mode
            if name=='init':data=init_script.encode();mode=stat.S_IFREG|0o755
            cpio_record(stream,name,mode,data,inode)
        cpio_record(stream,'dev/console',stat.S_IFCHR|0o600,inode=900001,major=5,minor=1)
        cpio_record(stream,'dev/null',stat.S_IFCHR|0o666,inode=900002,major=1,minor=3)
        cpio_record(stream,'TRAILER!!!',0,inode=900003)


def http_get(port,path):
    connection=http.client.HTTPConnection('127.0.0.1',port,timeout=3)
    try:
        connection.request('GET',path);response=connection.getresponse();return response.status,response.read()
    finally:connection.close()


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--tool-root',type=Path,required=True);parser.add_argument('--image-dir',type=Path,required=True)
    parser.add_argument('--iso',type=Path,help='Explicit product ISO; image-dir still supplies the independent fallback peer root and kernel')
    parser.add_argument('--scenario',choices=['one-dhcp','two-dhcp','one-fallback','two-fallback','three-dhcp','overlap'],required=True)
    parser.add_argument('--mutations',action='store_true',help='Exercise rename, WAN access, timed rollback and process crash recovery on two-dhcp.')
    parser.add_argument('--output-dir',type=Path,required=True)
    args=parser.parse_args();tools=args.tool_root.resolve();images=args.image_dir.resolve();out=args.output_dir.resolve();out.mkdir(parents=True,exist_ok=True)
    iso=args.iso.resolve() if args.iso else images/'aegis-validation-x86_64-bios.iso'
    if not iso.is_file():parser.error('Input product ISO does not exist')
    initial_iso_sha256=hashlib.file_digest(iso.open('rb'),'sha256').hexdigest()
    scenario=args.scenario;fallback='fallback' in scenario;count=1 if scenario.startswith('one') else 3 if scenario.startswith('three') else 2
    lan_address='192.168.0.1' if fallback else '192.168.77.10';wan_address='192.168.77.10' if scenario=='overlap' else '10.0.2.15'
    qmp_port,lan_port,wan_port,lan_socket,client_port=[free_port() for _ in range(5)]
    checks=[];failure=None;network=None;status=None;policy=None;screen=None
    def check(condition,label):
        if not condition:raise RuntimeError(label)
        checks.append({'test':label,'result':'PASS'});print('NETWORK PASS '+str(len(checks))+': '+label,flush=True)
    with tempfile.TemporaryDirectory(prefix='aegis-network-') as temporary:
        temporary=Path(temporary);processes=[];qmps=[]
        common=[str(tools/'usr/bin/qemu-system-x86_64'),'-L',str(tools/'usr/share/qemu'),'-bios',str(tools/'usr/share/seabios/bios-256k.bin'),'-machine','pc','-cpu','max','-accel','tcg','-m','768','-smp','2','-vga','none','-device','VGA,romfile='+str(tools/'usr/share/seabios/vgabios-stdvga.bin'),'-display','none','-serial','none','-monitor','none','-no-reboot','-no-shutdown']
        command=common+['-qmp',f'tcp:127.0.0.1:{qmp_port},server=on,wait=off','-boot','d','-cdrom',str(iso)]
        if count>=2:
            wan_net='192.168.77.0/24' if scenario=='overlap' else '10.0.2.0/24';wan_host='192.168.77.254' if scenario=='overlap' else '10.0.2.2'
            command+=['-netdev',f'user,id=wan,restrict=on,net={wan_net},host={wan_host},dhcpstart={wan_address},hostfwd=tcp:127.0.0.1:{wan_port}-{wan_address}:8443','-device','virtio-net-pci,netdev=wan,mac=52:54:00:12:34:01']
        if fallback:command+=['-netdev',f'socket,id=lan,listen=127.0.0.1:{lan_socket}']
        else:command+=['-netdev',f'user,id=lan,restrict=on,net=192.168.77.0/24,host=192.168.77.254,dhcpstart=192.168.77.10,hostfwd=tcp:127.0.0.1:{lan_port}-192.168.77.10:8443']
        command+=['-device',f'virtio-net-pci,netdev=lan,mac=52:54:00:12:34:{"01" if count==1 else "02"}']
        if count==3:command+=['-netdev','user,id=spare,restrict=on','-device','virtio-net-pci,netdev=spare,mac=52:54:00:12:34:03']
        env=dict(os.environ,LD_LIBRARY_PATH=str(tools/'usr/lib/x86_64-linux-gnu'))
        stderr=(temporary/'main.stderr').open('wb')
        process=subprocess.Popen(command,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=stderr);processes.append(process)
        try:
            qmp=Qmp(qmp_port,process);qmps.append(qmp);vga=Vga(qmp,temporary)
            if fallback:
                image=temporary/'client.cpio.gz';client_image(images/'root',image)
                client=common+['-kernel',str(images/'vmlinuz'),'-initrd',str(image),'-append','console=tty0 quiet net.ifnames=0','-netdev',f'socket,id=peer,connect=127.0.0.1:{lan_socket}','-device','virtio-net-pci,netdev=peer,mac=52:54:00:ab:00:01','-netdev',f'user,id=diagnostic,restrict=on,net=192.168.200.0/24,host=192.168.200.254,hostfwd=tcp:127.0.0.1:{client_port}-192.168.200.10:18081','-device','virtio-net-pci,netdev=diagnostic,mac=52:54:00:ab:00:02']
                client_stderr=(temporary/'client.stderr').open('wb');processes.append(subprocess.Popen(client,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=client_stderr))
                result=wait_for(lambda:(lambda r:r[1].decode().strip() if r[0]==200 else None)(http_get(client_port,'/result')),'static peer reaches DHCP-fallback web',timeout=180)
                if result!='PASS':
                    _,debug=http_get(client_port,'/log');raise RuntimeError('Fallback client failed: '+debug.decode(errors='replace')[-1000:])
                check(http_get(client_port,'/page-code')[1].strip()==b'200','Static LAN client reaches web UI with no DHCP server present')
                check(http_get(client_port,'/unauth-code')[1].strip()==b'401','Unauthenticated API is protected on fallback LAN')
                status=json.loads(http_get(client_port,'/status.json')[1]);network=json.loads(http_get(client_port,'/network.json')[1]);policy=json.loads(http_get(client_port,'/policy.json')[1])
                check(True,'Default admin/aegis web login works from a static LAN client')
            else:
                web=Web(lan_port,lan_address)
                wait_for(lambda:web.request('/healthz',auth=False)[0]==200,'automatic DHCP management HTTPS',timeout=120)
                check(web.request('/',auth=False)[0]==200,'Web UI is available before any console login or enrollment')
                check(web.request('/api/status',auth=False)[0]==401,'Unauthenticated API returns401')
                check(web.login()['username']=='admin','Default admin/aegis credentials authenticate web management')
                status=web.json('/api/status');network=web.json('/api/network');policy=web.json('/api/policy')
            screen=vga.visible_ocr()
            check(bool(re.search(r'login\s*:',screen,re.I)),'Untouched default ISO boot visibly reaches local VGA login')
            check(status['startup']['management_address']==lan_address,'Console/API management address matches the acquired or fallback address')
            check(len(network['inventory'])==count,'Every detected physical NIC is present in management inventory')
            lan=next(i for i in network['config']['interfaces'] if i['role']=='lan')
            check(lan['name']=='lan0','Default LAN name is assigned automatically')
            check(lan['mac'].endswith(':01' if count==1 else ':02'),'OneNIC usesNIC0 asLAN; multiNIC usesNIC1 asLAN')
            check(network['config']['management']['interfaces']==[lan['id']] and not network['config']['management']['allow_wan'],'Default web access is restricted to LAN identity')
            observation=next(i for i in network['runtime']['interfaces'] if i['id']==lan['id'])
            check(observation['source']==('fallback' if fallback else 'dhcp'),'LAN address-source status is truthful')
            check(f'{lan_address}/24' in observation['addresses'],'Effective LAN prefix and address match live configuration')
            check(bool(policy['dhcp'])==fallback,'DHCP server is enabled only for fallback/static LAN, never on an upstream-DHCP LAN')
            if count==1:check(not network['runtime']['forwarding_enabled'],'SingleNIC management does not enable forwarding')
            else:
                wan=next(i for i in network['config']['interfaces'] if i['role']=='wan')
                check(wan['mac'].endswith(':01') and wan['name']=='wan0','NIC0 automatically becomes WAN')
                check(no_web(wan_port,wan_address),'WAN cannot establish a management TLS session by default')
                check(network['runtime']['forwarding_enabled']==(scenario!='overlap'),'Forwarding is enabled only when learned LAN/WAN networks do not conflict')
            if scenario=='overlap':
                check(bool(network['runtime']['warnings']),'Learned subnet conflict is visible in network status')
                check(any(i['source']=='conflict' for i in network['runtime']['interfaces']),'Conflicting uplink is explicitly isolated')
            if count==3:
                spare=next(i for i in network['config']['interfaces'] if i['mac'].endswith(':03'))
                check(not spare['enabled'] and spare['name']=='nic2','Additional physical NIC is manageable and disabled by default')
                config=copy.deepcopy(network['config']);changed=next(i for i in config['interfaces'] if i['id']==spare['id'])
                changed.update(name='guest0',label='Guest LAN',role='lan',enabled=True,mtu=1400,
                               ipv4_mode='static',addresses=['10.88.0.1/24'],fallback_address=None,dhcp_server=False)
                staged=web.json('/api/network','PUT',{'expected_revision':config['revision'],'config':config})
                def spare_applied(enabled):
                    current=web.json('/api/network')
                    if (current.get('pending') or {}).get('phase')!='applied':return None
                    actual=next(i for i in current['inventory'] if i['id']==spare['id'])
                    if enabled:
                        return current if actual['name']=='guest0' and actual['mtu']==1400 and '10.88.0.1/24' in actual['addresses'] else None
                    return current if not actual['addresses'] and not actual['carrier'] else None
                network=wait_for(lambda:spare_applied(True),'enable, rename and statically address the additional NIC',timeout=100)
                check(next(i for i in network['config']['interfaces'] if i['id']==spare['id'])['role']=='lan','Additional NIC supports role change, enable, rename, MTU and actual static IPv4 configuration')
                web.json('/api/network/confirm','POST',{'id':staged['commit_id']})
                config=copy.deepcopy(web.json('/api/network')['config']);changed=next(i for i in config['interfaces'] if i['id']==spare['id'])
                changed.update(enabled=False,ipv4_mode='disabled',addresses=[])
                staged=web.json('/api/network','PUT',{'expected_revision':config['revision'],'config':config})
                network=wait_for(lambda:spare_applied(False),'disable and flush the additional physical NIC',timeout=100)
                check(True,'Disabling an edited NIC clears its live addresses and administratively closes the link')
                web.json('/api/network/confirm','POST',{'id':staged['commit_id']})
            if args.mutations:
                check(scenario=='two-dhcp','Mutation scenario uses a twoNIC DHCP fixture')
                config=copy.deepcopy(network['config']);changed=next(i for i in config['interfaces'] if i['id']==lan['id']);changed['name']='office0';changed['label']='Office LAN';changed['mtu']=1450
                staged=web.json('/api/network','PUT',{'expected_revision':config['revision'],'config':config})
                def applied(name):
                    current=web.json('/api/network')
                    return current if (current.get('pending') or {}).get('phase')=='applied' and any(i['name']==name for i in current['inventory']) else None
                network=wait_for(lambda:applied('office0'),'real LAN rename and policy apply',timeout=100)
                check(next(i for i in network['inventory'] if i['id']==lan['id'])['mtu']==1450,'Interface rename, label and MTU apply to the actual kernel NIC')
                check(web.json('/api/network/confirm','POST',{'id':staged['commit_id']})['confirmed'],'Reachable renamed management interface can be confirmed')
                config=copy.deepcopy(web.json('/api/network')['config']);config['management']['allow_wan']=True;config['management']['interfaces'].append(wan['id'])
                staged=web.json('/api/network','PUT',{'expected_revision':config['revision'],'config':config})
                wait_for(lambda:applied('office0'),'explicit WAN management setting applies',timeout=100)
                wan_web=Web(wan_port,wan_address)
                check(wait_for(lambda:wan_web.request('/',auth=False)[0]==200,'explicit WAN web access',timeout=20),'Explicit settings permit web access on selected WAN')
                web.json('/api/network/confirm','POST',{'id':staged['commit_id']})
                config=copy.deepcopy(web.json('/api/network')['config']);config['management']['allow_wan']=False;config['management']['interfaces']=[lan['id']]
                staged=web.json('/api/network','PUT',{'expected_revision':config['revision'],'config':config});wait_for(lambda:applied('office0'),'restore LAN-only management',timeout=100)
                web.json('/api/network/confirm','POST',{'id':staged['commit_id']});check(no_web(wan_port,wan_address),'Removing WAN web permission restores actual ingress denial')
                config=copy.deepcopy(web.json('/api/network')['config']);next(i for i in config['interfaces'] if i['id']==lan['id'])['name']='unconfirmed0'
                staged=web.json('/api/network','PUT',{'expected_revision':config['revision'],'config':config});wait_for(lambda:applied('unconfirmed0'),'unconfirmed rename applies',timeout=100)
                # Startup was already checked without input. Use the physical
                # console only now to inject process failures into this guest.
                vga.type('admin\n');vga.wait(lambda t:'Password:' in t,'console password prompt')
                vga.type('aegis\n');time.sleep(1)
                vga.type("printf 'AEGIS_%s\\n' SHELL_READY\n")
                vga.wait(lambda t:'AEGIS_SHELL_READY' in t,'authenticated administrator console')
                check(True,'Default admin/aegis console login opens a shell after unattended startup')
                vga.type('old=$(cat /run/aegis/network-monitor.pid); kill -9 "$old"; '
                         'for n in $(seq 1 20); do new=$(cat /run/aegis/network-monitor.pid 2>/dev/null); '
                         'if [ -n "$new" ] && [ "$new" != "$old" ] && kill -0 "$new" 2>/dev/null; then '
                         "printf 'AEGIS_%s\\n' MONITOR_RESPAWN_OK; break; fi; sleep 1; done\n")
                vga.wait(lambda t:'AEGIS_MONITOR_RESPAWN_OK' in t,'init respawns killed network monitor',timeout=30)
                check(True,'BusyBox init respawns the killed independent monitor during an unconfirmed change')
                print('Waiting for the real 120-second network confirmation timeout.',flush=True)
                def restored():
                    current=web.json('/api/network')
                    return current if current['pending'] is None and any(i['name']=='office0' for i in current['inventory']) else None
                network=wait_for(restored,'automatic timed rollback restores prior interface name',timeout=160)
                check(True,'Unconfirmed network change automatically restores prior physical name and reachable HTTPS')
                policy=web.json('/api/policy');check(policy['management']['interface']=='office0','Rollback restores policy references as well as the interface name')
                vga.type('/etc/init.d/S40aegis restart >/run/aegis/fault-injection.log 2>&1 & '
                         'for n in $(seq 1 100); do owner=$(cat /run/aegis/network-service.lock/pid 2>/dev/null); '
                         'if [ -n "$owner" ] && [ -f /run/aegis/network-configuring ] && kill -9 "$owner" 2>/dev/null; then '
                         "printf 'AEGIS_%s\\n' SERVICE_KILLED; break; fi; sleep 0.05; done\n")
                vga.wait(lambda t:'AEGIS_SERVICE_KILLED' in t,'kill an active network operation',timeout=20)
                vga.type('for n in $(seq 1 60); do '
                         'if [ ! -d /run/aegis/network-service.lock ] && [ ! -f /run/aegis/network-configuring ] && '
                         '[ ! -f /run/aegis/network-reconcile.request ] && '
                         "grep -q 'Recovered an interrupted network operation' /var/log/aegis-network.log; then "
                         "printf 'AEGIS_%s\\n' SERVICE_RECOVERED; break; fi; sleep 1; done\n")
                vga.wait(lambda t:'AEGIS_SERVICE_RECOVERED' in t,'clear stale operation lock and reconcile',timeout=70)
                wait_for(lambda:web.request('/healthz',auth=False)[0]==200,'management recovers after killed network operation',timeout=45)
                network=web.json('/api/network')
                check(any(i['name']=='office0' for i in network['inventory']),'Killed network operation automatically clears stale locks and restores reachable configured management')
                vga.type('if /etc/init.d/S40aegis stop >/run/aegis/rename-recovery.log 2>&1 && '
                         '/usr/sbin/ip link set office0 down && /usr/sbin/ip link set office0 name agtmp1 && '
                         '/etc/init.d/S40aegis start >>/run/aegis/rename-recovery.log 2>&1; then '
                         "printf 'AEGIS_%s\\n' TEMPORARY_RENAME_RECOVERED; fi\n")
                vga.wait(lambda t:'AEGIS_TEMPORARY_RENAME_RECOVERED' in t,'recover an interrupted temporary NIC name',timeout=55)
                wait_for(lambda:web.request('/healthz',auth=False)[0]==200,'management after temporary rename recovery',timeout=30)
                network=web.json('/api/network')
                check({i['name'] for i in network['inventory']}=={'wan0','office0'},'A physical NIC left at its temporary rename name recovers by MAC to the confirmed names and HTTPS')
            check(True,'Product VM used serial-disabled BIOS boot without any installation or role-selection input')
        except Exception as error:
            failure=str(error)
            if qmps:
                try:screen=Vga(qmps[0],temporary).visible_ocr()
                except Exception:pass
        finally:
            for qmp in qmps:
                try:qmp.call('quit');qmp.close()
                except Exception:pass
            for process in processes:
                if process.poll() is None:process.terminate()
                try:process.wait(timeout=5)
                except subprocess.TimeoutExpired:process.kill();process.wait()
            stderr.close()
            if fallback and 'client_stderr' in locals():client_stderr.close()
        final_iso_sha256=hashlib.file_digest(iso.open('rb'),'sha256').hexdigest()
        if initial_iso_sha256!=final_iso_sha256:
            failure='Input product ISO changed during qualification'+('; '+failure if failure else '')
        report={'scenario':scenario,'iso_sha256':initial_iso_sha256,'iso_sha256_after':final_iso_sha256,'passed':len(checks),'checks':checks,'failure':failure,'default_boot_input':False,'serial_device':False,'post_boot_console_fault_injection':args.mutations,'network':network,'status':status,'policy':policy,'visible_console_on_failure':screen if failure else None,'test_client_used':fallback,'test_client_scope':'Separate pinned engineering static peer and loopback diagnostic endpoint only; product boots the explicitly identified ISO' if fallback else None,'test_client_kernel_sha256':hashlib.file_digest((images/'vmlinuz').open('rb'),'sha256').hexdigest() if fallback else None,'temporary_screenshots':'Removed, not deliverables'}
        (out/(scenario+'.json')).write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps({k:report[k] for k in ['scenario','passed','failure','iso_sha256']}))
        if failure:raise SystemExit(1)


if __name__=='__main__':main()
