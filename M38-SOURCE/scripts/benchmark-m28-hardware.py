#!/usr/bin/env python3
"""Qualify a two-port Aegis on a routed, dedicated IPv4 test network."""
import argparse
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request

spec=importlib.util.spec_from_file_location('forwarding',Path(__file__).with_name('benchmark-m28-forwarding.py'))
bench=importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


def client_api(url,ca):
    origin=urllib.parse.urlsplit(url)
    if origin.scheme!='https' or not origin.hostname or origin.username or origin.password or origin.path not in ('','/') or origin.query or origin.fragment:
        raise ValueError('Supply the HTTPS appliance origin')
    token=os.environ['AEGIS_BENCH_TOKEN'].strip()
    if not token: raise ValueError('Supply an appliance token in AEGIS_BENCH_TOKEN')
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args):
            raise RuntimeError('Appliance redirected the benchmark request')
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),
                urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca)))
    def call(path,body=None):
        req=urllib.request.Request(url.rstrip('/')+'/api/'+path,
             data=None if body is None else json.dumps(body).encode(),
             headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
        with opener.open(req,timeout=10) as res:
            raw=res.read(20*1024*1024+1)
            bench.require(len(raw)<=20*1024*1024,'Appliance report exceeds budget')
            return json.loads(raw)
    return call


def snapshot(api,a):
    snap=api('snapshot')
    policy=snap['policy']
    bench.require(snap['pending_policy'] is None and policy['ips']['enabled'] and not policy['ips']['fail_open'],
                  'Use a confirmed policy with fail-closed inline IPS')
    detected=api('detection')
    bench.require(detected.get('running_current_rules') is True and detected.get('active_id'),
                  'The active detection pack must be running')
    status=api('status')
    bench.require(status.get('live_enforcement') is True,'Physical benchmark requires a live appliance')
    diag=api('dashboard')
    counters={}
    cards={}
    for mac in (a.ingress_mac,a.egress_mac):
        nic=api('network/offloads/inspect',{'interface_id':mac})
        bench.require(nic['available'],'Missing physical NIC')
        cards[mac]={'name':nic['name'],'driver':nic['driver'],'view':nic['view'],
                    'features':{f['feature']:f['active'] for f in nic['features']}}
        row=next(x for x in diag['interfaces'] if x['name']==nic['name'])
        counters[mac]={k:row[k] for k in ('rx_bytes','tx_bytes','rx_drops','tx_drops','rx_errors','tx_errors','speed_mbps')}
    bench.require(any(n['name'] in policy['ips']['interfaces'] for n in cards.values()),'Bench ports do not cross configured IPS')
    bench.require(any(r['id']=='m28-deny' and r['enabled'] and r['chain']=='forward' and r['action']=='drop'
        and r['protocol']=='udp' and 5029 in r['destination_ports'] for r in policy['rules']), 'Missing m28-deny UDP fixture')
    evidence={e['id'] for e in snap['evidence'] if e['source']=='suricata' and e['kind']=='alert'
        and e['src_ip']==bench.CLIENT and e['dst_ip']==bench.SERVER
        and f'Suricata signature {bench.SIGNATURE}:' in e['summary'] and 'Action: blocked' in e['summary']}
    sensor=status['telemetry']['sensor']
    bench.require(sensor['source_age_seconds'] is not None and sensor['source_age_seconds']<=sensor['stale_after_seconds'],
                  'Current sensor statistics required')
    return dict(epoch=sensor['source_epoch'],decoded=sensor['totals']['decoder_packets'],cards=cards,counters=counters,
                alerts=evidence,policy=policy['revision'],pack=detected['active_id'])


def collect(a,report):
    api=client_api(a.appliance,a.ca)
    for n in a.streams:
        for reverse in (False,True):
            for trial in range(1,a.trials+1):
                pre=snapshot(api,a)
                args=['iperf3','-B',bench.CLIENT,'-c',bench.SERVER,'-P',str(n),'-t',str(a.seconds),'-J']
                if reverse: args.append('-R')
                with tempfile.TemporaryFile() as output, bench.child(args,stdout=output) as job:
                    time.sleep(1)
                    bench.require(job.poll() is None,'Could not establish the load')
                    bench.probes()
                    bench.require(job.poll() is None,'Load ended before the controls finished')
                    bench.require(job.wait(timeout=a.seconds+15)==0,'iperf3 failed')
                    output.seek(0); result=json.load(output)
                end=time.monotonic()+20
                while True:
                    post=snapshot(api,a)
                    bench.require(all(pre[k]==post[k] for k in ('epoch','policy','pack','cards')),
                                  'Inspection, policy or NIC drift invalidated the trial')
                    if post['alerts']-pre['alerts'] and post['decoded']>pre['decoded']: break
                    bench.require(time.monotonic()<end,'Missing fresh canary or packet evidence')
                    time.sleep(.5)
                deltas={}
                for mac in pre['cards']:
                    old,new=pre['counters'][mac],post['counters'][mac]
                    bench.require(old['speed_mbps']==new['speed_mbps'],'Link speed changed during the trial')
                    deltas[mac]={k:new[k]-old[k] for k in old if k!='speed_mbps'}
                    bench.require(all(v>=0 for v in deltas[mac].values()),'Port counters reset during the trial')
                    bench.require(not any(deltas[mac][k] for k in ('rx_drops','tx_drops','rx_errors','tx_errors')),
                                  'NIC recorded packet loss or errors during the trial')
                src,dst=(a.egress_mac,a.ingress_mac) if reverse else (a.ingress_mac,a.egress_mac)
                received=result['end']['sum_received']
                bench.require(received['bytes']>0 and min(deltas[src]['rx_bytes'],deltas[dst]['tx_bytes'])>=received['bytes'],
                              'Named NIC counters did not account for the received payload')
                report['cases'].append(dict(streams=n,direction='reverse' if reverse else 'forward',trial=trial,
                    receiver_bps=received['bits_per_second'],retransmits=result['end']['sum_sent'].get('retransmits'),
                    ports=post['cards'],port_deltas=deltas,link_mbps={m:c['speed_mbps'] for m,c in post['counters'].items()},
                    detected_packets=post['decoded']-pre['decoded'],new_ips_alerts=len(post['alerts']-pre['alerts']),
                    policy_revision=post['policy'],detection_pack=post['pack']))
                bench.write_report(a.output,report)


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    modes=cli.add_subparsers(dest='mode',required=True)
    receive=modes.add_parser('receiver',help='Run the two bounded UDP canary listeners on the far endpoint')
    measure=modes.add_parser('measure',help='Run from the near endpoint with iperf3 installed')
    for parser in (receive,measure):
        parser.add_argument('--client',type=ipaddress.IPv4Address,required=True)
        parser.add_argument('--server',type=ipaddress.IPv4Address,required=True)
    measure.add_argument('--appliance',required=True)
    measure.add_argument('--ca',type=Path)
    measure.add_argument('--ingress-mac',required=True)
    measure.add_argument('--egress-mac',required=True)
    measure.add_argument('--output',type=Path,required=True)
    measure.add_argument('--trials',type=int,default=3)
    measure.add_argument('--seconds',type=int,default=15)
    measure.add_argument('--streams',nargs='+',type=int,default=[1,4,8])
    a=cli.parse_args()
    if a.client==a.server: cli.error('Use two routed endpoints')
    bench.CLIENT,bench.SERVER=str(a.client),str(a.server)
    if a.mode=='receiver': bench.receiver();return
    if a.ingress_mac==a.egress_mac or not 1<=a.trials<=10 or not 10<=a.seconds<=120 or not 1<=len(a.streams)<=8 or any(not 1<=n<=32 for n in a.streams):
        cli.error('Use distinct NICs, 1–10 trials, 10–120 seconds and up to eight stream counts from 1 to 32')
    report=dict(scope='physical routed IPv4 with inline IPS',complete=False,cases=[],client=bench.CLIENT,server=bench.SERVER)
    bench.write_report(a.output,report)
    try:
        collect(a,report)
        report.update(complete=True,summary=bench.summarize(report['cases']))
    except Exception as error:
        report['failure']=str(error)
        raise
    finally:
        bench.write_report(a.output,report)


if __name__=='__main__':
    main()
