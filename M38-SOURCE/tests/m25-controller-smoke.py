"""Exercise unattended response through a compiled M25 controller on loopback."""
import argparse
import contextlib
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.request


@contextlib.contextmanager
def lab(binary, directory):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    token = (directory / 'token').read_text().strip()
    base = f'http://127.0.0.1:{port}'

    def api(path, body=None):
        req = urllib.request.Request(base+'/api/'+path,
            headers={'Authorization':'Bearer '+token, 'Content-Type':'application/json'},
            data=json.dumps(body).encode() if body is not None else None)
        with urllib.request.urlopen(req, timeout=5) as result:
            return json.load(result)

    p = subprocess.Popen([binary,'serve','--state-dir',directory,'--listen',f'127.0.0.1:{port}'],
                         stdout=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if p.poll() is not None:
                raise RuntimeError('lab exited during startup')
            try:
                api('status')
                break
            except OSError:
                time.sleep(.05)
        yield api
    finally:
        p.terminate()
        p.wait(timeout=10)


def alert(id_, t, sid, peer):
    return dict(id=id_, timestamp=t, source='suricata', kind='alert', src_ip='192.168.50.20',
                dst_ip=f'203.0.113.{peer}', severity=9, summary=f'Suricata signature {sid}: lab receipt')


def seed(directory):
    """Seed only reference minutes and one flow anchor on the stopped lab."""
    t = int(time.time())
    statefile = directory / 'state.json'
    state = json.loads(statefile.read_text())
    assert state['policy']['ai']['mode'] == 'autonomous'
    anchor = alert('reference-anchor', t, 1, 10)
    anchor.update(kind='flow', severity=1)
    state['evidence'] = [anchor]
    state['policy']['ai']['max_duration_seconds'] = 5
    statefile.write_text(json.dumps(state))
    minute = t // 60
    bins = [dict(minute=0,bits=[[0,0],[0,0]]) for _ in range(10)]
    for m in range(minute-8,minute):
        bins[m%10] = dict(minute=m,bits=[[1,0],[1,0]])
    bins[minute%10] = dict(minute=minute,bits=[[65535,0],[1023,0]])
    digest = hashlib.sha256(json.dumps(anchor,separators=(',',':')).encode()).hexdigest()
    cache = dict(schema=1,saved_at=t,generation=state['generation'],anchor=digest,
                 model=dict(hosts={anchor['src_ip']:dict(last_seen=t,bins=bins)},capacity_skips=0))
    (directory/'behavior-cache-v1.json').write_text(json.dumps(cache))
    return t


def wait_for(read, predicate, seconds=10):
    end = time.monotonic()+seconds
    while time.monotonic()<end:
        value = read()
        if predicate(value):
            return value
        time.sleep(.08)
    raise AssertionError('expected state transition did not occur')


def run(binary):
    with tempfile.TemporaryDirectory(prefix='aegis-m25-') as tmp:
        path = Path(tmp)
        subprocess.run([binary,'init','--autonomous','--state-dir',path],check=True)
        t = seed(path)
        with lab(binary,path) as api:
            assert api('status')['live_enforcement'] is False
            one, two = alert('alert-one',t,1,10), alert('alert-two',t,2,11)
            assert api('evidence',dict(events=[one]))['accepted'] == 1
            assert api('evidence',dict(events=[one]))['accepted'] == 0
            assert not api('snapshot')['active_actions']
            assert api('evidence',dict(events=[two]))['accepted'] == 1
            row = wait_for(lambda:api('status')['autonomous_response'],lambda r:r['active']==1)['decisions'][0]
            assert row['host']=='192.168.50.20' and set(row['evidence_ids'])=={'alert-one','alert-two'}
            assert 'threshold' in row['reason'] and row['status']=='active'
        with lab(binary,path) as api:
            final = wait_for(lambda:api('status')['autonomous_response'],
                lambda r: r['decisions'] and r['decisions'][0]['status']=='expired' and not api('snapshot')['active_actions'])
            assert final['active']==0 and len(final['decisions'])==1
    print('PASS M25 compiled controller event-to-block, restart, expiry and receipt deduplication')


if __name__ == '__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('binary',type=Path)
    run(str(parser.parse_args().binary.resolve(strict=True)))
