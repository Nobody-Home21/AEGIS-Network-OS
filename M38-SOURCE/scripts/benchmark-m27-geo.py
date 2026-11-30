#!/usr/bin/env python3
"""Benchmark Geo import and lab policy activation through a disposable loopback controller."""
import argparse
import concurrent.futures
import hashlib
import json
import math
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.request


def write_fixture(path, rows, family, shape):
    base = 0 if family == 'ipv4' else 0x20010db8000000000000000000000000
    step = rows - 1 if rows < 17 else 65537
    while math.gcd(step, rows) != 1:
        step += 1
    with path.open('w', encoding='ascii', newline='\n') as out:
        for i in range(rows):
            index = (i * step) % rows if shape == 'shuffled' else i
            address = base + index * (2 if shape == 'fragmented' else 1)
            out.write(f'{address},{address},US,USA\n')


def run(binary, rows, family, shape):
    with tempfile.TemporaryDirectory(prefix='aegis-m27-bench-') as tmp:
        tmp = Path(tmp)
        state = tmp/'state'
        subprocess.run([binary,'init','--state-dir',state],check=True,stdout=subprocess.DEVNULL)
        token = (state/'token').read_text().strip()
        csv = tmp/'ranges.csv'
        write_fixture(csv,rows,family,shape)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0))
            port=sock.getsockname()[1]
        origin=f'http://127.0.0.1:{port}'
        def api(path, body=None, method=None):
            req=urllib.request.Request(origin+'/api/'+path,method=method,
                data=None if body is None else json.dumps(body).encode(),
                headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
            with urllib.request.urlopen(req,timeout=1800) as response:
                return json.load(response)
        process=subprocess.Popen([binary,'serve','--state-dir',state,'--listen',f'127.0.0.1:{port}'],
                                 stdout=subprocess.DEVNULL)
        try:
            for _ in range(150):
                if process.poll() is not None: raise RuntimeError('controller exited')
                try:
                    with urllib.request.urlopen(origin+'/healthz',timeout=1): break
                except OSError: time.sleep(.1)
            status=api('status')
            if status['live_enforcement']: raise RuntimeError('benchmark requires lab mode')
            ticket=api('updates/upload',{'expected_bytes':csv.stat().st_size})
            offset=0
            with csv.open('rb') as source:
                for block in iter(lambda: source.read(ticket['max_chunk_bytes']),b''):
                    offset=api('updates/chunk',{'id':ticket['id'],'offset':offset,'data_hex':block.hex()})['offset']
            def measure(call):
                timings=[]
                def timed():
                    start=time.monotonic()
                    result=call()
                    return result,time.monotonic()-start
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    future=pool.submit(timed)
                    while not future.done():
                        sent=time.monotonic()
                        api('status')
                        timings.append(1000*(time.monotonic()-sent))
                        if not future.done(): time.sleep(.05)
                    result,elapsed=future.result()
                ordered=sorted(timings)
                return result,dict(seconds=elapsed,samples=len(ordered),api_ms={
                    'p'+str(p):ordered[max(0,math.ceil(len(ordered)*p/100)-1)] if ordered else None
                    for p in (50,95,99)})
            info,import_stats=measure(lambda:api('geo/import',{'upload_id':ticket['id'],'family':family}))
            meta=info['database']
            if meta['row_count']!=rows or info['activated']: raise RuntimeError('import result mismatch')
            policy=api('snapshot')['policy']
            config=policy['geo']
            config['enabled']=True
            config['database_sha256' if family=='ipv4' else 'ipv6_database_sha256']=meta['sha256']
            config['blocked_countries']=['US']
            config['scopes']=[dict(id='benchmark',enabled=True,chain='forward',direction='inbound',interfaces=[policy['interfaces'][0]['name']])]
            outcome,stage_stats=measure(lambda:api('geo',{'expected_revision':policy['revision'],'config':config},'PUT'))
            api('policy/confirm',{'id':outcome['commit_id']})
            peak=int(next(line for line in Path(f'/proc/{process.pid}/status').read_text().splitlines() if line.startswith('VmHWM:')).split()[1])
            return dict(rows=rows,family=family,shape=shape,input_bytes=meta['bytes'],sha256=meta['sha256'],
                        import_metrics=import_stats,lab_stage_metrics=stage_stats,peak_controller_rss_kib=peak)
        finally:
            process.terminate()
            try: process.wait(timeout=10)
            except subprocess.TimeoutExpired: process.kill(); process.wait()


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--controller',type=Path,required=True)
    cli.add_argument('--rows',type=int,nargs='+',default=[1000000,5000000,10000000])
    cli.add_argument('--families',nargs='+',choices=['ipv4','ipv6'],default=['ipv4','ipv6'])
    cli.add_argument('--shapes',nargs='+',choices=['ordered','shuffled','fragmented'],default=['ordered','shuffled','fragmented'])
    cli.add_argument('--output',type=Path,required=True)
    args=cli.parse_args()
    if any(n<1 or n>10000000 for n in args.rows): cli.error('rows must be between 1 and 10000000')
    binary=args.controller.resolve(strict=True)
    with binary.open('rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
    report=dict(controller_sha256=digest,live_enforcement=False,complete=False,cases=[])
    args.output.write_text(json.dumps(report,indent=2)+'\n')
    for n in args.rows:
        for family in args.families:
            for shape in args.shapes:
                case=run(binary,n,family,shape)
                report['cases'].append(case)
                args.output.write_text(json.dumps(report,indent=2)+'\n')
                print(json.dumps(case),flush=True)
    report['complete']=True
    args.output.write_text(json.dumps(report,indent=2)+'\n')


if __name__=='__main__': main()
