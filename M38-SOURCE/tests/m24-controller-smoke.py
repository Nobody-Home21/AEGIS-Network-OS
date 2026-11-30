"""Exercise a freshly built controller on loopback with disposable state."""
import argparse
import json
import socket
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

def run(binary):
    with tempfile.TemporaryDirectory(prefix='aegis-m24-') as state:
        subprocess.run([binary, 'init', '--state-dir', state], check=True)
        token = (Path(state)/'token').read_text().strip()
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        base = f'http://127.0.0.1:{port}'
        def api(path, payload=None):
            req = urllib.request.Request(base+'/api/'+path, headers={
                'Authorization':'Bearer '+token, 'Content-Type':'application/json'
            }, data=json.dumps(payload).encode() if payload is not None else None)
            with urllib.request.urlopen(req, timeout=10) as response:
                return json.load(response)
        for launch in range(2):
            p = subprocess.Popen([binary, 'serve', '--state-dir', state, '--listen', f'127.0.0.1:{port}'],
                                 stdout=subprocess.DEVNULL)
            try:
                for _ in range(100):
                    if p.poll() is not None:
                        raise RuntimeError('controller exited during startup')
                    try:
                        with urllib.request.urlopen(base+'/healthz', timeout=1):
                            break
                    except OSError:
                        time.sleep(.1)
                status = api('status')
                assert status['live_enforcement'] is False and status['behavior']['schema'] == 1
                if launch == 0:
                    assert status['behavior']['active'] == 0
                    for asset in ['behavior-ui.js', 'service-flow.js']:
                        with urllib.request.urlopen(base+'/'+asset,timeout=5) as response:
                            assert response.status == 200 and 'javascript' in response.headers['Content-Type']
                    event = {'id':'m24-smoke', 'source':'suricata', 'kind':'flow', 'severity':1,
                             'timestamp':int(time.time()), 'src_ip':'192.0.2.7', 'dst_ip':'198.51.100.4',
                             'summary':'Synthetic disposable lab flow'}
                    assert api('evidence',{'events':[event]})['accepted'] == 1
                    assert api('evidence',{'events':[event]})['accepted'] == 0
                else:
                    assert status['behavior_cache'] == 'restored'
                report = api('status')['behavior']
                assert report['warming'] == 1 and report['rows'][0]['observed'] == [1, 1]
                assert api('snapshot')['active_actions'] == []
            finally:
                p.terminate()
                p.wait(timeout=10)
    print('PASS M24 compiled lab API, assets, duplicate ingest, restart, advisory-only flow')

if __name__ == '__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('binary',type=Path)
    run(str(parser.parse_args().binary.resolve(strict=True)))
