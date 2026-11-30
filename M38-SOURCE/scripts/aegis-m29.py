#!/usr/bin/env python3
"""M29 guarded Linux bonding and marked-traffic SD-WAN controller.

Standalone, root-operated CLI. No HTTP endpoint. Dry-run by default.
Does not alter AEGIS's main routing table, firewall, NAT or IPS rules.
"""
import argparse
import fcntl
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

MODES = {'802.3ad', 'balance-rr', 'active-backup', 'balance-xor', 'balance-tlb', 'balance-alb', 'broadcast'}
HASH = {'layer2', 'layer2+3', 'layer3+4', 'encap2+3', 'encap3+4', 'vlan+srcmac'}
IFACE = re.compile(r'^[A-Za-z][A-Za-z0-9_.-]{0,14}$')


def require(test, message):
    if not test:
        raise ValueError(message)


def interface(s):
    require(isinstance(s, str) and IFACE.fullmatch(s) is not None, 'invalid interface name')
    return s


def load(path):
    p = Path(path)
    require(p.stat().st_size <= 65536, 'configuration too large')
    with p.open(encoding='utf-8') as f:
        value = json.load(f)
    require(isinstance(value, dict), 'configuration must be object')
    return value


def run(*args, check=True):
    p = subprocess.run(list(args), capture_output=True, text=True, timeout=12)
    if check and p.returncode:
        raise RuntimeError('%s: %s' % (' '.join(args[:4]), p.stderr.strip()[:400]))
    return p


def ip_json(*args):
    return json.loads(run('ip', '-j', *args).stdout)


def links():
    return {x['ifname']: x for x in ip_json('link', 'show')}


def routes_all():
    return ip_json('-4', 'route', 'show', 'table', 'all') + ip_json('-6', 'route', 'show', 'table', 'all')


def bond_plan(config, observed=None, routes=None, addresses=None):
    require(set(config) <= {'name','mode','members','miimon_ms','lacp_rate','hash_policy','min_links','primary','mtu','protected_interfaces'}, 'unknown bonding option')
    name = interface(config['name'])
    mode = config['mode']
    require(mode in MODES, 'unsupported bond mode')
    members = config['members']
    require(isinstance(members, list) and 2 <= len(members) <= 16, 'bond needs 2-16 members')
    members = [interface(x) for x in members]
    require(len(set(members)) == len(members) and name not in members, 'duplicate/member bond name')
    miimon = config.get('miimon_ms', 100)
    require(type(miimon) is int and 50 <= miimon <= 5000, 'miimon_ms outside 50-5000')
    mtu = config.get('mtu', 1500)
    require(type(mtu) is int and 576 <= mtu <= 9216, 'MTU outside supported configuration range')
    hp = config.get('hash_policy', 'layer2+3')
    require(hp in HASH, 'unsupported hash policy')
    rate = config.get('lacp_rate', 'slow')
    require(rate in ('slow','fast'), 'invalid LACP rate')
    minimum = config.get('min_links', 1)
    require(type(minimum) is int and 1 <= minimum <= len(members), 'invalid min_links')
    primary = config.get('primary')
    require(primary is None or (mode == 'active-backup' and primary in members), 'primary requires active-backup member')
    protected = config.get('protected_interfaces', [])
    require(isinstance(protected, list) and all(isinstance(x, str) for x in protected), 'invalid protected interfaces')
    require(not set(members).intersection(protected), 'protected/management interface cannot be enslaved')
    require(mode == '802.3ad' or ('min_links' not in config and 'lacp_rate' not in config), 'LACP options require 802.3ad')
    require(mode in ('802.3ad','balance-xor') or 'hash_policy' not in config, 'hash policy not applicable to bond mode')
    if observed is None: observed = links()
    if routes is None: routes = routes_all()
    if addresses is None: addresses = {x['ifname']: x.get('addr_info',[]) for x in ip_json('address','show')}
    require(name not in observed, 'bond name exists; refusing modification')
    for member in members:
        require(member in observed, 'missing member: '+member)
        link = observed[member]
        require(link.get('link_type','ether') == 'ether', 'member must be Ethernet: '+member)
        require(not link.get('master'), 'member has master: '+member)
        require('UP' not in link.get('flags',[]), 'member must first be administratively DOWN: '+member)
        require(not addresses.get(member), 'member has addresses: '+member)
        require(not any(r.get('dev') == member or any(n.get('dev') == member for n in r.get('nexthops',[])) for r in routes), 'member participates in route: '+member)
        require(not any(other.get('link') == member or other.get('parent') == member for other in observed.values()), 'member has dependent child: '+member)
    cmds = [['ip','link','add','name',name,'type','bond','mode',mode,'miimon',str(miimon)]]
    if mode == '802.3ad': cmds += [['ip','link','set','dev',name,'type','bond','lacp_rate',rate,'min_links',str(minimum)]]
    if mode in ('802.3ad','balance-xor'): cmds += [['ip','link','set','dev',name,'type','bond','xmit_hash_policy',hp]]
    cmds += [['ip','link','set','dev',name,'mtu',str(mtu)]]
    for member in members:
        cmds += [['ip','link','set','dev',member,'down'], ['ip','link','set','dev',member,'master',name], ['ip','link','set','dev',member,'mtu',str(mtu)]]
    if primary: cmds += [['ip','link','set','dev',name,'type','bond','primary',primary]]
    cmds += [['ip','link','set','dev',name,'up']]
    for member in members: cmds += [['ip','link','set','dev',member,'up']]
    return cmds


def apply_bond(config):
    cmds = bond_plan(config)
    name, members = config['name'], config['members']
    created = False
    previous_mtu = {member: links()[member].get('mtu') for member in members}
    try:
        for i, cmd in enumerate(cmds):
            run(*cmd)
            if i == 0: created = True
        require(Path('/sys/class/net', name, 'bonding', 'mode').read_text().split()[0] == config['mode'], 'bond mode not verified')
        for member in members:
            require(Path('/sys/class/net', member, 'master').resolve().name == name, 'bond membership unverified')
    except Exception:
        if created:
            for member in members:
                run('ip','link','set','dev',member,'down',check=False)
                run('ip','link','set','dev',member,'nomaster',check=False)
                if previous_mtu[member]:
                    run('ip','link','set','dev',member,'mtu',str(previous_mtu[member]),check=False)
            run('ip','link','del','dev',name,check=False)
        raise


def validate_sdwan(config):
    require(set(config) <= {'table','mark','priority','uplinks','probe_timeout_ms','failure_threshold','recovery_threshold','hold_down_seconds'}, 'unknown SD-WAN option')
    table = config['table']; priority = config['priority']; mark = config['mark']
    require(type(table) is int and 100 <= table <= 252, 'table must be dedicated 100..252')
    require(type(priority) is int and 10000 <= priority <= 30000, 'invalid rule priority')
    require(isinstance(mark, str) and re.fullmatch(r'0x[0-9a-fA-F]{1,8}',mark) and int(mark,16) != 0, 'invalid fwmark')
    uplinks = config['uplinks']
    require(isinstance(uplinks,list) and 1 <= len(uplinks) <= 8, '1-8 uplinks required')
    seen = set()
    for u in uplinks:
        require(isinstance(u, dict) and set(u) == {'name','device','gateway','weight','probes'}, 'uplink fields invalid')
        interface(u['device']); interface(u['name'])
        require(u['name'] not in seen and u['device'] not in seen, 'duplicate uplink identifier/device')
        seen.add(u['name']); seen.add(u['device'])
        require(ipaddress.ip_address(u['gateway']).version == 4, 'M29 supports IPv4 gateways only')
        require(type(u['weight']) is int and 1 <= u['weight'] <= 256, 'weight must be 1..256')
        require(isinstance(u['probes'], list) and 2 <= len(u['probes']) <= 4, '2-4 independent probes required')
        for p in u['probes']:
            require(isinstance(p,dict) and set(p) == {'host','port'}, 'probe fields invalid')
            require(ipaddress.ip_address(p['host']).version == 4 and type(p['port']) is int and 1 <= p['port'] <= 65535, 'invalid probe target')
    for key,lo,hi in [('probe_timeout_ms',100,5000),('failure_threshold',1,10),('recovery_threshold',1,10),('hold_down_seconds',0,600)]:
        v = config.get(key, {'probe_timeout_ms':800,'failure_threshold':3,'recovery_threshold':3,'hold_down_seconds':10}[key])
        require(type(v) is int and lo <= v <= hi, 'invalid '+key)
    return config


def probe_link(device, host, port, timeout_ms):
    # Requires root/CAP_NET_RAW; the interface binding prevents using another ISP.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout_ms / 1000)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, (device+'\0').encode())
        try:
            s.connect((host,port))
            return True
        except (OSError, socket.timeout):
            return False


def update_health(config, previous, observations, now=None):
    """Pure hysteresis, bounded inputs; successful probes require strict majority."""
    now = time.time() if now is None else now
    result = {}
    for u in config['uplinks']:
        name = u['name']; old = previous.get(name,{})
        vals = observations[name]
        require(len(vals) == len(u['probes']), 'probe count mismatch')
        ok = sum(bool(v) for v in vals) > len(vals)//2
        up = old.get('up',False)
        good = min(100000, (old.get('good',0)+1) if ok else 0)
        bad = min(100000, (old.get('bad',0)+1) if not ok else 0)
        changed = old.get('changed', -1e12)
        if up and bad >= config.get('failure_threshold',3): up,changed = False,now
        if not up and good >= config.get('recovery_threshold',3) and now-changed >= config.get('hold_down_seconds',10): up,changed = True,now
        result[name] = {'up':up,'good':good,'bad':bad,'changed':changed}
    return result


def route_command(config, health):
    selected = [u for u in config['uplinks'] if health.get(u['name'],{}).get('up',False)]
    prefix = ['ip','-4','route','replace','table',str(config['table'])]
    if not selected: return prefix+['unreachable','default','metric','1']
    if len(selected) == 1:
        u = selected[0]
        return prefix+['default','via',u['gateway'],'dev',u['device'],'metric','1']
    result = prefix+['default','scope','global','metric','1']
    for u in selected: result += ['nexthop','via',u['gateway'],'dev',u['device'],'weight',str(u['weight'])]
    return result


def rule_text(config):
    return ['ip','-4','rule','add','priority',str(config['priority']),'fwmark',config['mark']+'/0xffffffff','lookup',str(config['table'])]


def atomic_json(path, obj):
    path = Path(path); path.parent.mkdir(parents=True,exist_ok=True)
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix='.m29-')
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(obj,f,sort_keys=True); f.flush(); os.fsync(f.fileno())
        os.chmod(temp,0o600); os.replace(temp,path)
        dirfd = os.open(path.parent,os.O_RDONLY)
        try: os.fsync(dirfd)
        finally: os.close(dirfd)
    finally:
        if os.path.exists(temp): os.unlink(temp)


def sdwan_once(config, state_path, apply):
    config = validate_sdwan(config)
    state_path = Path(state_path)
    lock_path = state_path.with_suffix('.lock')
    lock_path.parent.mkdir(parents=True,exist_ok=True)
    with lock_path.open('a+') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        existing = json.loads(state_path.read_text()) if state_path.exists() else {}
        import hashlib
        digest = hashlib.sha256(json.dumps(config,sort_keys=True).encode()).hexdigest()
        require(not existing or existing.get('configuration_hash') == digest, 'configuration differs from owned state; explicit migration required')
        observed_links = links()
        for u in config['uplinks']:
            require(u['device'] in observed_links, 'uplink missing: '+u['device'])
        timeout = config.get('probe_timeout_ms',800)
        obs = {u['name']:[probe_link(u['device'],p['host'],p['port'],timeout) for p in u['probes']] for u in config['uplinks']}
        health = update_health(config,existing.get('health',{}),obs)
        cmd = route_command(config,health)
        plan = {'probes':obs,'health':health,'route_command':cmd,'rule_command':rule_text(config),'applied':False,'warning':'Only fwmark-matched IPv4 traffic is routed; install classification/NAT separately with AEGIS policy.'}
        if not apply: return plan
        require(os.geteuid()==0, 'root required')
        rules = run('ip','-4','-j','rule','show').stdout
        rules_obj = json.loads(rules)
        ours = [r for r in rules_obj if r.get('priority') == config['priority']]
        if not existing:
            require(not ours, 'policy routing priority already occupied')
            require(not ip_json('-4','route','show','table',str(config['table'])), 'routing table already occupied')
        else:
            require(len(ours)==1 and str(ours[0].get('table','')) in (str(config['table']),), 'owned fwmark rule changed/missing')
            require(str(ours[0].get('fwmark','')).lower() in (config['mark'].lower(), str(int(config['mark'],16))), 'owned fwmark changed')
        before = ip_json('-4','route','show','table',str(config['table']))
        if existing:
            require(before == existing.get('installed_routes'), 'routing table drift; refusing overwrite')
        rule_created = False
        try:
            if not existing:
                run(*rule_text(config)); rule_created = True
            run(*cmd)
            new_routes = ip_json('-4','route','show','table',str(config['table']))
            require(len(new_routes) == 1, 'route verification failed')
            atomic_json(state_path, {'configuration_hash':digest,'health':health,'installed_routes':new_routes,'table':config['table'],'priority':config['priority'],'mark':config['mark'],'last_route_command':cmd})
            plan['applied'] = True
        except Exception:
            run('ip','-4','route','flush','table',str(config['table']),check=False)
            for entry in before:
                # Preserve fail-closed behavior rather than reconstruct arbitrary route JSON.
                if existing and existing.get('last_route_command'):
                    run(*existing['last_route_command'],check=False)
                    break
            if rule_created:
                run('ip','-4','rule','del','priority',str(config['priority']),check=False)
            raise
        return plan


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('operation', choices=['bond-plan','bond-create','sdwan-once'])
    ap.add_argument('--config',required=True)
    ap.add_argument('--state',default='/var/lib/aegis/m29-sdwan.json')
    ap.add_argument('--apply',action='store_true')
    ap.add_argument('--ack-disruptive',action='store_true')
    args = ap.parse_args()
    conf = load(args.config)
    if args.operation.startswith('bond'):
        plan = bond_plan(conf)
        if args.operation == 'bond-create' and args.apply:
            require(args.ack_disruptive,'bond creation requires --ack-disruptive and maintenance window')
            require(os.geteuid()==0,'root required')
            apply_bond(conf)
        print(json.dumps({'commands':plan,'applied':args.operation=='bond-create' and args.apply},indent=2))
    else: print(json.dumps(sdwan_once(conf,args.state,args.apply),indent=2))


if __name__ == '__main__':
    try: main()
    except (ValueError, RuntimeError, OSError, KeyError, json.JSONDecodeError) as e:
        print('AEGIS M29: '+str(e),file=sys.stderr); sys.exit(2)
