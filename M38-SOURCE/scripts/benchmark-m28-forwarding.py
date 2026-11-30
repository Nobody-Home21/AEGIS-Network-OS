#!/usr/bin/env python3
"""Measure protected IPv4 forwarding with isolated network namespaces, nftables and Suricata NFQUEUE."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
SERVER = '198.18.0.2'
CLIENT = '192.168.50.2'
SIGNATURE = 9910028
MARKER = 'AEGIS-M28-INSPECTION'
PYTHON = sys.executable


def require(value, message):
    if not value:
        raise RuntimeError(message)


def run(argv, **kwargs):
    return subprocess.run(list(map(str, argv)), check=True, text=True, capture_output=True,
                          timeout=kwargs.pop('timeout', 30), **kwargs).stdout


def identity(pid):
    return os.stat(f'/proc/{pid}/ns/net').st_ino


@contextlib.contextmanager
def child(argv, **kwargs):
    p = subprocess.Popen(list(map(str, argv)), **kwargs)
    try:
        yield p
    finally:
        if p.poll() is None:
            p.terminate()
        try:
            p.wait(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def netcmd(pid, *args):
    return ['nsenter', '-t', str(pid), '-n', *args]


def peer(stack, router_name, address, gateway):
    sleeper = stack.enter_context(child(['unshare', '--net', 'sleep', 'infinity']))
    end = time.monotonic() + 5
    while identity(sleeper.pid) == identity('self'):
        require(sleeper.poll() is None and time.monotonic() < end, 'Cannot create endpoint namespace')
        time.sleep(.03)
    run(['ip','link','add',router_name,'type','veth','peer','name','endpoint'])
    run(['ip','link','set','endpoint','netns',sleeper.pid])
    run(['ip','address','add',gateway+'/24','dev',router_name])
    run(['ip','link','set',router_name,'up'])
    for args in [('link','set','lo','up'),('address','add',address+'/24','dev','endpoint'),
                 ('link','set','endpoint','up'),('route','add','default','via',gateway)]:
        run(netcmd(sleeper.pid,'ip',*args))
    return sleeper.pid


def receiver():
    import selectors
    with selectors.DefaultSelector() as selector, contextlib.ExitStack() as stack:
        for port in (5028,5029):
            sock = stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM))
            sock.bind((SERVER,port))
            selector.register(sock,selectors.EVENT_READ)
        while True:
            for key,_ in selector.select():
                data,addr = key.fileobj.recvfrom(256)
                if addr[0] == CLIENT and len(data)<=96 and data.startswith(b'AEGIS-M28-'):
                    key.fileobj.sendto(data,addr)


def probes():
    # Same live receiver serves both ports. Control replies bracket the two denial probes.
    for port,prefix,allowed in [(5028,'AEGIS-M28-CLEAR',True),(5029,'AEGIS-M28-CLEAR',False),
                               (5028,MARKER,False),(5028,'AEGIS-M28-CLEAR',True)]:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.bind((CLIENT,0))
            sock.settimeout(1.5)
            msg=(prefix+'-'+secrets.token_hex(8)).encode()
            sock.connect((SERVER,port))
            sock.send(msg)
            try:
                data=sock.recv(256)
                require(data==msg, 'Canary payload mismatch')
                received=True
            except TimeoutError:
                received=False
            require(received==allowed, f'Unexpected forwarding result on UDP {port} with {prefix}')


def firewall_count():
    table=json.loads(run(['nft','-j','list','chain','inet','aegis','forward']))
    for entry in table['nftables']:
        rule=entry.get('rule',{})
        if rule.get('comment')=='manual:m28-deny':
            return next(x['counter']['packets'] for x in rule['expr'] if 'counter' in x)
    raise RuntimeError('Compiled deny rule missing from installed kernel table')


def alert_count(logs):
    log=logs/'eve.json'
    if not log.is_file():
        return 0
    hits=0
    with log.open() as lines:
        for line in lines:
            try: event=json.loads(line)
            except ValueError: continue
            alert=event.get('alert',{})
            if (event.get('event_type')=='alert' and alert.get('signature_id')==SIGNATURE
                    and alert.get('action')=='blocked' and event.get('src_ip')==CLIENT
                    and event.get('dest_ip')==SERVER and event.get('dest_port')==5028):
                hits+=1
    return hits


def queue_stats():
    for line in Path('/proc/net/netfilter/nfnetlink_queue').read_text().splitlines():
        fields=line.split()
        if int(fields[0])==28:
            return tuple(map(int,fields[5:8]))  # queue drops, userspace drops, packet sequence
    raise RuntimeError('Inspection queue 28 has no consumer')


def fixture_policy():
    policy=json.loads((ROOT/'config/example-policy.json').read_text())
    policy['ips'].update(enabled=True,interfaces=['lan0'],queue_num=28,fail_open=False)
    policy['nat']=[]
    deny=dict(policy['rules'][0],id='m28-deny',name='M28 forwarding fixture',action='drop',
              protocol='udp',destination_ports=[5029])
    policy['rules'].insert(0,deny)
    return policy


def summarize(cases):
    groups={}
    for case in cases:
        groups.setdefault((case['direction'],case['streams']),[]).append(case['receiver_bps'])
    return [dict(direction=d,streams=s,trials=len(v),median_bps=statistics.median(v),
                 min_bps=min(v),max_bps=max(v)) for (d,s),v in groups.items()]


def write_report(path,report):
    with tempfile.NamedTemporaryFile('w',dir=path.parent,delete=False) as f:
        json.dump(report,f,indent=2)
        f.write('\n')
    os.replace(f.name,path)


def qualify(a, report):
    require(identity('self')!=int(os.environ['AEGIS_M28_PARENT_NETNS']), 'Isolation check failed')
    require({r['ifname'] for r in json.loads(run(['ip','-j','link']))}=={'lo'},
            'Benchmark requires a fresh namespace with only loopback')
    with tempfile.TemporaryDirectory(prefix='aegis-m28-') as tmp, contextlib.ExitStack() as stack:
        tmp=Path(tmp)
        client=peer(stack,'lan0',CLIENT,'192.168.50.1')
        server=peer(stack,'wan0',SERVER,'198.18.0.1')
        run(['sysctl','-qw','net.ipv4.ip_forward=1'])
        cfg=tmp/'policy.json'
        cfg.write_text(json.dumps(fixture_policy()))
        rules=run([a.controller,'compile','--config',cfg])
        run(['nft','-f','-'],input=rules)
        report['nft_sha256']=hashlib.sha256(rules.encode()).hexdigest()
        report['suricata']=run(['suricata','-V']).strip()
        rule=tmp/'canary.rules'
        rule.write_text(f'drop udp {CLIENT} any -> {SERVER} 5028 (msg:"AEGIS M28 benign inspection canary"; content:"{MARKER}"; sid:{SIGNATURE}; rev:1;)\n')
        stack.enter_context(child(netcmd(server,PYTHON,__file__,'_receiver')))
        server_log=stack.enter_context((tmp/'iperf.log').open('w'))
        iperf=stack.enter_context(child(netcmd(server,'iperf3','-s','-B',SERVER),stdout=server_log,stderr=subprocess.STDOUT))
        log=stack.enter_context((tmp/'suricata.log').open('w'))
        sensor=stack.enter_context(child(['suricata','-c',a.suricata_config,'-S',rule,'-q','28','-l',tmp,
            '--set','unix-command.enabled=no','--pidfile',tmp/'suricata.pid'],stdout=log,stderr=subprocess.STDOUT))
        end=time.monotonic()+60
        while True:
            try: queue_stats(); break
            except (RuntimeError,FileNotFoundError): pass
            require(sensor.poll() is None and time.monotonic()<end,'Suricata failed to bind NFQUEUE. Check NFQ support and the supplied YAML.')
            time.sleep(.2)
        report['policy_revision']=fixture_policy()['revision']
        for streams in a.streams:
            for reverse in (False,True):
                for trial in range(1,a.trials+1):
                    before=queue_stats()
                    alerts=alert_count(tmp)
                    drops=firewall_count()
                    cmd=netcmd(client,'iperf3','-c',SERVER,'-P',str(streams),'-t',str(a.seconds),'-J')
                    if reverse: cmd.append('-R')
                    with tempfile.TemporaryFile() as output, child(cmd,stdout=output,stderr=subprocess.PIPE) as load:
                        time.sleep(1)
                        require(load.poll() is None,'Load exited before canary checks')
                        run(netcmd(client,PYTHON,__file__,'_probes'),timeout=12)
                        require(load.poll() is None,'Load ended before the concurrent probes finished')
                        require(load.wait(timeout=a.seconds+15)==0,'iperf3 failed')
                        output.seek(0)
                        result=json.load(output)
                    until=time.monotonic()+12
                    while alert_count(tmp)<=alerts and time.monotonic()<until: time.sleep(.25)
                    after=queue_stats()
                    require(sensor.poll() is None and iperf.poll() is None,'Benchmark service exited')
                    require(after[:2]==before[:2] and after[2]>before[2], 'Inspection queue lost packets or stopped advancing')
                    require(firewall_count()>drops and alert_count(tmp)>alerts,'Missing firewall or inline IPS denial evidence')
                    bps=result['end']['sum_received']['bits_per_second']
                    require(bps>0,'No measured forwarding throughput')
                    case=dict(direction='reverse' if reverse else 'forward',streams=streams,trial=trial,
                            receiver_bps=bps,retransmits=result['end']['sum_sent'].get('retransmits'),
                            queue_packets=after[2]-before[2],firewall_denials=firewall_count()-drops,
                            sensor_denials=alert_count(tmp)-alerts)
                    report['cases'].append(case)
                    write_report(a.output,report)
                    print(json.dumps(case),flush=True)


def main():
    if sys.argv[1:]==['_receiver']: receiver(); return
    if sys.argv[1:]==['_probes']: probes(); return
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--controller',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--seconds',type=int,default=15)
    parser.add_argument('--trials',type=int,default=3)
    parser.add_argument('--streams',type=int,nargs='+',default=[1,4,8])
    parser.add_argument('--suricata-config',type=Path,default=Path('/etc/suricata/suricata.yaml'))
    parser.add_argument('--isolated',action='store_true',help=argparse.SUPPRESS)
    a=parser.parse_args()
    if not 10<=a.seconds<=120 or not 1<=a.trials<=10 or not a.streams or len(a.streams)>8 or not all(1<=n<=32 for n in a.streams):
        parser.error('Use 10–120 seconds, 1–10 trials and up to eight stream counts from 1 to 32.')
    a.controller=a.controller.resolve(strict=True)
    a.output=a.output.resolve()
    if not a.isolated:
        report=dict(complete=False,cases=[],scope='isolated Linux veth IPv4 forwarding with inline Suricata',kernel=os.uname().release)
        with a.controller.open('rb') as f: report['controller_sha256']=hashlib.file_digest(f,'sha256').hexdigest()
        for tool in ('ip','nft','iperf3','suricata','nsenter','unshare','sysctl'):
            if not shutil.which(tool):
                report['failure']='Missing dependency: '+tool
                write_report(a.output,report)
                raise SystemExit(report['failure'])
        write_report(a.output,report)
        args=['unshare','--net']
        if os.geteuid()!=0: args.extend(['--user','--map-root-user'])
        env=dict(os.environ,AEGIS_M28_PARENT_NETNS=str(identity('self')))
        rc=subprocess.run(args+[PYTHON,__file__,*sys.argv[1:],'--isolated'],env=env).returncode
        if rc and 'failure' not in (saved:=json.loads(a.output.read_text())):
            saved['failure']='Could not start or finish the isolated qualification'
            write_report(a.output,saved)
        raise SystemExit(rc)
    report=json.loads(a.output.read_text())
    try:
        qualify(a, report)
        report.update(complete=True,summary=summarize(report['cases']))
    except Exception as exc:
        report['failure']=str(exc)
        raise
    finally:
        write_report(a.output,report)


if __name__=='__main__':
    main()
