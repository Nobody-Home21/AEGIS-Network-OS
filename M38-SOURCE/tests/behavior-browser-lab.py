"""Rendered M24 operator workflow. Historical lab controller supplies auth and legacy
APIs. M24 status and flow rows are explicit UI test fixtures. No enforcement."""
import json
import os
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
checks = []

def check(condition, name):
    if not condition:
        raise AssertionError(name)
    checks.append(name)
    print('PASS', name, flush=True)

def run(base):
    origin = 'http://aegis.test'
    stamp = int(time.time()) // 60 * 60
    host = '192.0.2.7'
    rows = [{'host': host, 'window_start': stamp, 'state': 'elevated', 'flags': 3,
             'samples': 7, 'observed': [37, 22], 'median': [4, 2], 'threshold': [16, 8],
             'history': [[4,2], None, [4,2], [5,2], [4,1], [4,2], [4,2], [3,2], [37,22]]}]
    for i in range(12):
        rows.append({**rows[0], 'host': f'2001:db8::{i+10}', 'state':'warming', 'flags':0,
                     'samples':2, 'threshold':[0,0], 'history':[None]*6+[[1,1]]*3})
    report = {'schema':1, 'enabled':True, 'as_of':stamp, 'stale':0, 'warming':12, 'elevated':1,
              'monitoring':0, 'active':13, 'host_limit':256, 'capacity_skips':2, 'rows':rows}
    flow = {'id':'eve-test-escape','src_ip':host,'dst_ip':'198.51.100.4','source':'suricata',
            'kind':'flow','timestamp':stamp,'severity':1,'summary':'<img src=x onerror=alert(1)>'}
    mode = {'value':'active'}
    authenticated = False
    def serve(route):
        nonlocal authenticated
        path = route.request.url[len(origin):]
        if not path.startswith('/api/'):
            filename = 'index.html' if path == '/' else path.lstrip('/')
            allowed = {'index.html','app.css','security-ui.js','app.js','behavior-ui.js','service-flow.js'}
            if filename not in allowed:
                return route.fulfill(status=404, body='')
            mime = {'html':'text/html','js':'application/javascript','css':'text/css'}[filename.split('.')[-1]]
            return route.fulfill(body=(ROOT/'web'/filename).read_bytes(),content_type=mime,
                                 headers={'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'"})
        if mode['value']=='failure' and path=='/api/status':
            return route.fulfill(status=503,json={'error':'fixture refresh failure'})
        request = urllib.request.Request(base+path,method=route.request.method,
            data=route.request.post_data_buffer,headers={k:v for k,v in route.request.headers.items()
                if k in ['authorization','content-type']})
        try:
            with urllib.request.urlopen(request,timeout=10) as response:
                data, code = json.load(response), response.status
        except urllib.error.HTTPError as error:
            data, code = json.load(error), error.code
        if path=='/api/auth/login' and code==200:
            authenticated = True
        if code==200 and path=='/api/status' and mode['value']!='missing':
            data['behavior'] = dict(report, enabled=mode['value']!='paused')
            if mode['value']=='empty':
                data['behavior'].update(active=0, elevated=0, warming=0, rows=[])
        if code==200 and path=='/api/snapshot':
            data['evidence'] = [flow]
        route.fulfill(status=code,json=data)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.environ.get('CHROMIUM','/usr/bin/chromium'),
                                     args=['--no-sandbox'])
        page = browser.new_page(viewport={'width':1440,'height':920})
        errors=[]
        page.on('pageerror',lambda error:errors.append(str(error)))
        page.route(origin+'/**',serve)
        page.goto(origin+'/')
        page.locator('#password').fill('aegis')
        page.get_by_role('button',name='Open console').click()
        page.get_by_role('heading',name='System dashboard').wait_for()
        check(authenticated,'real disposable controller login, current console assets')
        page.locator('nav [data-page="intelligence"]').click()
        page.get_by_role('heading',name=host).wait_for()
        check(page.locator('.bi-feature svg').count()==2,'both host features rendered')
        check(page.get_by_text('<img src=x onerror=alert(1)>',exact=True).is_visible()
              and page.locator('.bi-events img').count()==0,'sensor text rendered inert')
        page.locator('[data-action="behavior-filter"][data-id="warming"]').click()
        check(page.locator('.bi-host').count()==8,'filter and first page')
        page.locator('[data-action="behavior-page"][data-id="next"]').click()
        check(page.locator('.bi-host').count()==4,'second page of hosts')
        page.locator('.bi-host').last.click()
        check(page.get_by_role('heading',name='2001:db8::21').is_visible(),'IPv6 host investigation')
        page.locator('[data-action="behavior-filter"][data-id="monitoring"]').click()
        check(page.get_by_text('No hosts match this filter').is_visible(),'empty filtered results')
        page.locator('[data-action="behavior-filter"][data-id="elevated"]').focus()
        page.keyboard.press('Enter')
        check(page.locator('[data-action="behavior-filter"][data-id="elevated"]').evaluate('e=>e===document.activeElement'),
              'keyboard selection retains focus after rendering')
        for value, text in [('failure','Refresh failed.'),('paused','Behavior learning is paused'),
                            ('missing','Behavior telemetry unavailable'),('empty','Waiting for flow observations')]:
            mode['value']=value
            page.locator('#refresh').click()
            page.get_by_text(text,exact=False).first.wait_for()
            check(True,value+' state visible')
        mode['value']='active'
        page.locator('#refresh').click()
        page.get_by_role('heading',name=host).wait_for()
        check(True,'refresh recovers the selected view')
        page.set_viewport_size({'width':390,'height':844})
        check(page.evaluate('document.documentElement.scrollWidth <= innerWidth'),'mobile page fits viewport')
        check(page.locator('.bi-feature').first.bounding_box()['width']<390,'mobile chart fits viewport')
        page.get_by_role('button',name='Defense queue',exact=True).last.click()
        page.get_by_role('heading',name='Defense queue').wait_for()
        check(True,'handoff to existing defense queue')
        page.locator('#logout').click()
        check(page.locator('#workspace').inner_text()=='' and page.locator('#login').is_visible(),'lock clears host details')
        check(not errors,'no uncaught browser errors')
        browser.close()

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as state:
        exe=Path(os.environ.get('AEGIS_BROWSER_LAB_BIN',ROOT/'bin/aegis'))
        with socket.socket() as probe:
            probe.bind(('127.0.0.1',0))
            port=probe.getsockname()[1]
        base=f'http://127.0.0.1:{port}'
        subprocess.run([str(exe),'init','--state-dir',state],check=True,stdout=subprocess.DEVNULL)
        proc=subprocess.Popen([str(exe),'serve','--state-dir',state,'--listen',f'127.0.0.1:{port}'],
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                try:
                    with urllib.request.urlopen(base+'/healthz',timeout=1): break
                except OSError: time.sleep(.05)
            run(base)
        finally:
            proc.terminate()
            proc.wait(timeout=10)
        print(f'{len(checks)} checks passed')
