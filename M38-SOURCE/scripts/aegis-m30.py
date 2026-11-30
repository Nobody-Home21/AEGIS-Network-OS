#!/usr/bin/env python3
"""AEGIS M30: conservative dual-stack WAN route controller (no firewall marking).

The only live mutations allowed are dedicated IP route tables and exact-owned rules.
NO firewall/NAT modification. Never run this tool against production traffic without
an external classifier that has been independently validated with the AEGIS firewall.
"""
import argparse
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

class Unsafe(Exception):
    pass

def need(ok, why):
    if not ok: raise Unsafe(why)

def exec_ip(*args, check=True):
    p = subprocess.run(['ip',*map(str,args)], capture_output=True, text=True, timeout=10)
    if check and p.returncode: raise Unsafe('ip command failed: '+p.stderr.strip()[:280])
    return p

def ipjson(*args):
    return json.loads(exec_ip('-j',*args).stdout)

def safe_device(s):
    need(isinstance(s,str) and re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,14}',s) and s != 'lo','invalid interface name')
    return s

def validate(cfg):
    need(type(cfg)==dict and set(cfg)=={'version','table4','table6','priority4','priority6','mark','uplinks'}, 'unknown/missing config fields')
    need(cfg['version']==1,'unsupported configuration version')
    for field in ('table4','table6'):
        need(type(cfg[field]) is int and 1000 <= cfg[field] <= 32000,'routing table outside dedicated range')
    need(cfg['table4'] != cfg['table6'],'IPv4 and IPv6 table numbers must differ')
    for field in ('priority4','priority6'):
        need(type(cfg[field]) is int and 10000 <= cfg[field] <= 30000,'invalid routing rule priority')
    need(cfg['priority4'] != cfg['priority6'],'rule priority collision')
    need(type(cfg['mark']) is str and re.fullmatch('0x[0-9a-fA-F]{1,8}',cfg['mark']) and int(cfg['mark'],16) > 0, 'invalid mark')
    need(type(cfg['uplinks']) is list and 1<=len(cfg['uplinks'])<=8,'1-8 uplinks required')
    names=set(); devices=set()
    for u in cfg['uplinks']:
        need(type(u)==dict and set(u)=={'name','device','weight','ipv4','ipv6'},'invalid uplink fields')
        safe_device(u['device']); safe_device(u['name'])
        need(u['name'] not in names and u['device'] not in devices,'repeated interface/name')
        names.add(u['name']); devices.add(u['device'])
        need(type(u['weight']) is int and 1 <= u['weight'] <= 256,'invalid weight')
        need(u['ipv4'] is not None or u['ipv6'] is not None,'uplink has no address family')
        for key,version in (('ipv4',4),('ipv6',6)):
            a=u[key]
            if a is None: continue
            need(type(a)==dict and set(a)=={'gateway','address','probes'},'invalid family attributes')
            gateway=ipaddress.ip_address(a['gateway']); address=ipaddress.ip_interface(a['address'])
            need(gateway.version==version and address.version==version,'gateway/address family mismatch')
            need(not gateway.is_multicast and not gateway.is_unspecified and not gateway.is_loopback,'invalid gateway')
            need(gateway in address.network and gateway!=address.ip,'gateway must be on directly connected uplink subnet')
            need(type(a['probes']) is list and 2 <=len(a['probes'])<=4,'2-4 probe endpoints required')
            targets=set()
            for p in a['probes']:
                need(type(p)==dict and set(p)=={'host','port'},'invalid probe')
                host=ipaddress.ip_address(p['host'])
                need(host.version==version and not host.is_multicast and not host.is_unspecified and not host.is_loopback,'invalid probe address')
                need(type(p['port']) is int and 1<=p['port']<=65535,'invalid probe port')
                need(str(host) not in targets,'duplicate probe destination')
                targets.add(str(host))
    return cfg

def digest(obj):
    return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def routes(cfg, family, health):
    key='ipv4' if family==4 else 'ipv6'
    table=cfg['table4'] if family==4 else cfg['table6']
    selected=[u for u in cfg['uplinks'] if u[key] is not None and health.get(u['name'],{}).get(key,{}).get('up')]
    prefix=['-'+str(family),'route','replace','table',str(table)]
    if not selected: return prefix+['unreachable','default','metric','1']
    if len(selected)==1:
        u=selected[0];return prefix+['default','via',u[key]['gateway'],'dev',u['device'],'metric','1']
    cmd=prefix+['default','scope','global','metric','1']
    for u in selected: cmd+=['nexthop','via',u[key]['gateway'],'dev',u['device'],'weight',str(u['weight'])]
    return cmd

def update(cfg, prior, samples, now, failure=3, recovery=3, hold=10):
    result={}
    for u in cfg['uplinks']:
        old=prior.get(u['name'],{}); result[u['name']]={}
        for key in ('ipv4','ipv6'):
            if u[key] is None: continue
            vals=samples[u['name']][key]
            need(len(vals)==len(u[key]['probes']) and all(type(x) is bool for x in vals),'invalid probe sample')
            success=sum(vals)>len(vals)//2
            past=old.get(key,{})
            up=bool(past.get('up',False));good=(min(100000,int(past.get('good',0))+1) if success else 0);bad=(min(100000,int(past.get('bad',0))+1) if not success else 0)
            changed=float(past.get('changed',-1e12))
            if up and bad>=failure: up=False;changed=now
            elif not up and good>=recovery and now-changed>=hold: up=True;changed=now
            result[u['name']][key]={'up':up,'good':good,'bad':bad,'changed':changed}
    return result

def probe(device,source,host,port,timeout):
    a=ipaddress.ip_address(host)
    af=socket.AF_INET if a.version==4 else socket.AF_INET6
    try:
        with socket.socket(af,socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,(device+'\0').encode())
            s.bind((source,0))
            s.connect((host,port))
            return True
    except (OSError,TimeoutError): return False

def verify_live(cfg):
    observed={x['ifname']:x for x in ipjson('address','show')}
    need(os.geteuid()==0,'root privilege required to verify live interfaces')
    for u in cfg['uplinks']:
        dev=u['device']; need(dev in observed,'uplink missing: '+dev)
        entry=observed[dev]
        need(entry.get('operstate')!='DOWN' and 'UP' in entry.get('flags',[]),'uplink down: '+dev)
        for key in ('ipv4','ipv6'):
            a=u[key]
            if a is None:continue
            family='inet' if key=='ipv4' else 'inet6'
            source=str(ipaddress.ip_interface(a['address']).ip)
            need(any(x.get('family')==family and x.get('local')==source and int(x.get('prefixlen',-1))==ipaddress.ip_interface(a['address']).network.prefixlen for x in entry.get('addr_info',[])), 'configured source address not assigned on '+dev)
            # An explicit device-bound gateway neighbor check avoids a probe escaping over another WAN.
            gw=a['gateway']
            resolved=ipjson('-4' if key=='ipv4' else '-6','route','get',gw,'from',source,'oif',dev)
            need(bool(resolved) and resolved[0].get('dev')==dev and not resolved[0].get('gateway'),'gateway does not have a directly connected route on '+dev)

def rule(cfg,family):
    return ['-'+str(family),'rule','add','priority',str(cfg['priority4'] if family==4 else cfg['priority6']),'fwmark',cfg['mark']+'/0xffffffff','lookup',str(cfg['table4'] if family==4 else cfg['table6'])]

def snapshot(cfg):
    return {str(f):{'rules':ipjson('-'+str(f),'rule','show'),'routes':ipjson('-'+str(f),'route','show','table',str(cfg['table4'] if f==4 else cfg['table6']))} for f in (4,6)}

def owns(cfg, state, current):
    for f in (4,6):
        key=str(f); table=cfg['table4'] if f==4 else cfg['table6']; priority=cfg['priority4'] if f==4 else cfg['priority6']
        selected=[r for r in current[key]['rules'] if r.get('priority')==priority]
        if not state:
            need(not selected and not current[key]['routes'],'rule priority or routing table occupied')
        else:
            need(len(selected)==1 and str(selected[0].get('table'))==str(table),'managed rule drift')
            mark=selected[0].get('fwmark','')
            need(mark and int(str(mark),0)==int(cfg['mark'],16),'managed rule mark drift')
            need(current[key]['routes']==state['installed'][key]['routes'],'managed route drift')

def atomic_write(path, value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix='.aegis-m30-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as out:
            json.dump(value,out,sort_keys=True);out.flush();os.fsync(out.fileno())
        os.chmod(tmp,0o600);os.replace(tmp,path)
        dfd=os.open(path.parent,os.O_RDONLY)
        try:os.fsync(dfd)
        finally:os.close(dfd)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def cycle(cfg,state_path,apply=False,observer=None):
    validate(cfg)
    state_path=Path(state_path)
    state_path.parent.mkdir(parents=True,exist_ok=True)
    with open(str(state_path)+'.lock','a+') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        old=json.loads(state_path.read_text()) if state_path.exists() else {}
        need(not old or old.get('digest')==digest(cfg),'config change requires explicit reset / migration')
        if apply:verify_live(cfg)
        samples={}
        for u in cfg['uplinks']:
            samples[u['name']]={}
            for key in ('ipv4','ipv6'):
                if u[key] is None:continue
                a=u[key];source=str(ipaddress.ip_interface(a['address']).ip)
                samples[u['name']][key]=[observer(u['device'],source,p['host'],p['port']) if observer else probe(u['device'],source,p['host'],p['port'],0.8) for p in a['probes']]
        health=update(cfg,old.get('health',{}),samples,time.time())
        cmds=[routes(cfg,f,health) for f in (4,6)]
        report={'health':health,'samples':samples,'commands':cmds,'applied':False,'warning':'No firewall/conntrack/NAT classification installed: routing tables are dormant unless separately marked.'}
        if not apply:return report
        now=snapshot(cfg);owns(cfg,old,now)
        changed=[]; created=[]
        try:
            for f,cmd in zip((4,6),cmds):
                exec_ip(*cmd);changed.append(f)
            # Activate rules only after both tables contain a fail-closed route.
            if not old:
                for f in (4,6):exec_ip(*rule(cfg,f));created.append(f)
            installed=snapshot(cfg)
            for f in (4,6):
                key=str(f)
                need(len(installed[key]['routes'])==1,'route postcondition failed')
            atomic_write(state_path,{'digest':digest(cfg),'health':health,'installed':installed,'last_commands':{str(f):cmd for f,cmd in zip((4,6),cmds)}})
            report['applied']=True
        except Exception:
            # Fail CLOSED: do not restore an obsolete or unvalidated forwarding route.
            for f in (4,6):
                table=cfg['table4'] if f==4 else cfg['table6']
                exec_ip('-'+str(f),'route','replace','table',str(table),'unreachable','default','metric','1',check=False)
            # An unowned first apply must not retain a classifier rule.
            for f in created:
                table=cfg['table4'] if f==4 else cfg['table6']
                exec_ip('-'+str(f),'rule','del','priority',str(cfg['priority4'] if f==4 else cfg['priority6']),'fwmark',cfg['mark']+'/0xffffffff','lookup',str(table),check=False)
            raise
        return report

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('operation',choices=['plan','once','monitor','status'])
    ap.add_argument('--config',required=True)
    ap.add_argument('--state',default='/var/lib/aegis/m30-sdwan.json')
    ap.add_argument('--apply',action='store_true')
    ap.add_argument('--interval',type=int,default=5)
    a=ap.parse_args();cfg=validate(json.loads(Path(a.config).read_text()))
    if a.operation=='status':
        print(json.dumps(json.loads(Path(a.state).read_text()) if Path(a.state).exists() else {'configured':False},indent=2));return
    if a.operation=='monitor':
        need(a.apply,'monitor needs explicit --apply')
        need(2<=a.interval<=300,'interval must be 2..300 seconds')
        while True:
            print(json.dumps(cycle(cfg,a.state,True)),flush=True)
            time.sleep(a.interval)
    else: print(json.dumps(cycle(cfg,a.state,a.apply and a.operation=='once'),indent=2))

if __name__=='__main__':
    try:main()
    except (Unsafe,OSError,ValueError,KeyError,subprocess.TimeoutExpired) as e:
        print('M30 REFUSED: '+str(e),file=sys.stderr);sys.exit(2)
