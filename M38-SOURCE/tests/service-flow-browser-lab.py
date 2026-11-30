#!/usr/bin/env python3
"""Real UI smoke against a disposable AEGIS lab API.

The retained source17 binary supplies only actual authenticated API state.
Browser asset routing supplies *current milestone21* HTML/CSS/JS because source18
was not recompiled on this host. No packet enforcement is claimed.
"""
import json, os, socket, subprocess, tempfile, time, urllib.request, urllib.error
from pathlib import Path
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parent.parent
exe=root/'bin/aegis'
checks=[]
work=tempfile.TemporaryDirectory(prefix='aegis-flow21-lab-')
with socket.socket() as sock:
 sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
base=f'http://127.0.0.1:{port}'
def check(condition,description):
 if not condition:raise AssertionError(description)
 checks.append(description)
 print('PASS:',description,flush=True)
r=subprocess.run([str(exe),'init','--state-dir',work.name],capture_output=True,text=True,timeout=15)
check(r.returncode==0,'Disposable AEGIS lab state created')
token=(Path(work.name)/'token').read_text().strip()
p=subprocess.Popen([str(exe),'serve','--state-dir',work.name,'--listen',f'127.0.0.1:{port}'],cwd=root,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
def req(path,method='GET',data=None):
 body=json.dumps(data).encode() if data is not None else None
 request=urllib.request.Request(base+'/api/'+path,method=method,data=body,headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
 try:
  with urllib.request.urlopen(request,timeout=35) as response:return json.load(response)
 except urllib.error.HTTPError as error:
  raise RuntimeError(f'HTTP {error.code} {path}: {error.read().decode()}') from error
try:
 for i in range(120):
  try:
   if urllib.request.urlopen(base+'/healthz',timeout=1).status==200:break
  except Exception:time.sleep(.1)
 else:raise RuntimeError('Real lab server startup failed')
 check(req('status')['live_enforcement'] is False,'Real API reports lab, not packet enforcement')
 with sync_playwright() as pw:
  browser=pw.chromium.launch(executable_path='/usr/bin/chromium',headless=True,args=['--no-sandbox'])
  page=browser.new_page(viewport={'width':1440,'height':920},reduced_motion='reduce')
  errors=[]
  page.on('pageerror',lambda exc:errors.append(str(exc)))
  # Managed Chromium blocks localhost URLs. Browser transport is adapted to
  # the genuine local HTTP controller, never a fixture or synthetic API body.
  # Existing product scripts and CSS are loaded byte-for-byte into the DOM.
  import urllib.error
  def real_http(_source,url,options=None):
   options=options or {}
   body=options.get('body')
   request=urllib.request.Request(base+url,data=body.encode() if body is not None else None,
      method=options.get('method','GET'),headers=options.get('headers') or {})
   try:
    with urllib.request.urlopen(request,timeout=35) as response:
     return {'status':response.status,'data':json.load(response)}
   except urllib.error.HTTPError as e:
    return {'status':e.code,'data':json.load(e)}
  page.expose_binding('realHttp',real_http)
  markup=(root/'web/index.html').read_text()
  for script in ['security-ui.js','service-flow.js','app.js']:
   markup=markup.replace(f'<script src="/{script}" defer></script>','')
  page.set_content(markup)
  page.add_style_tag(content=(root/'web/app.css').read_text())
  page.evaluate('''() => {window.fetch = async (url,options={}) => {
    const r=await window.realHttp(url,options);
    return new Response(JSON.stringify(r.data),{status:r.status,headers:{'Content-Type':'application/json'}});
  };}''')
  for script in ['security-ui.js','service-flow.js','app.js']:
   page.add_script_tag(content=(root/'web'/script).read_text())
  page.locator('#username').fill('admin');page.locator('#password').fill('aegis')
  page.get_by_role('button',name='Open console').click()
  page.get_by_role('heading',name='System dashboard').wait_for(timeout=25000)
  page.locator('nav [data-group="services"]').evaluate('(el)=>el.open=true')
  page.locator('nav [data-page="flow"]').click()
  page.get_by_role('heading',name='Live service flow').wait_for(timeout=25000)
  page.locator('.sf-node[data-id="dhcpv4"]').wait_for(timeout=20000)
  check(page.locator('.sf-node[data-id="dhcpv4"]').count()==1,'Enabled DHCPv4 appears as a graph node')
  check(page.locator('.sf-node[data-id="dhcpv6"]').count()==0,'Disabled DHCPv6 is absent from real graph')
  check(page.locator('.sf-node[data-id="squid"]').count()==0,'Disabled web proxy is absent from real graph')
  check(page.locator('.sf-node[data-id="ai"]').count()==0,'Unconfigured AI provider is absent from real graph')
  check(page.locator('.sf-node[data-id="management"]').count()==1,'Authenticated core management is represented')
  check('no packet enforcement' in page.locator('.sf-honesty').inner_text().lower(),'Lab-only status explicitly warns no enforcement')
  page.screenshot(path='/mnt/data/aegis-flow21-service-flow-real-lab.png',full_page=True)
  page.locator('.sf-node[data-id="dhcpv4"]').click()
  check('Lab mode does not inspect host services' in page.locator('.sf-detail').inner_text(),'Service inspection uses real backend detail')
  # Stop the DHCPv4 service via the authenticated real policy transaction.
  snapshot=req('snapshot');policy=snapshot['policy']
  result=req('services','PUT',{'expected_revision':policy['revision'],'dns':policy['dns'],'dhcp':policy['dhcp'],'dhcp_reservations':policy.get('dhcp_reservations',[]),'dhcpv4_enabled':False})
  check(result.get('changed') is not False,'Real controller accepts disabling DHCPv4 in disposable lab')
  pending=req('network').get('pending')
  if pending:
   req('network/confirm','POST',{'id':pending['id']})
  page.locator('.sf-node[data-id="dhcpv4"]').wait_for(state='detached',timeout=20000)
  check(page.locator('.sf-node[data-id="dns"]').count()==1,'DNS remains while DHCPv4 removed')
  check(page.locator('.sf-node[data-id="dhcpv6"]').count()==0,'DHCPv6 remains independently disabled')
  # Re-enable; observe automatic refresh without browser reload.
  now=req('snapshot')['policy'];result=req('services','PUT',{'expected_revision':now['revision'],'dns':now['dns'],'dhcp':now['dhcp'],'dhcp_reservations':now.get('dhcp_reservations',[]),'dhcpv4_enabled':True})
  pending=req('network').get('pending')
  if pending:req('network/confirm','POST',{'id':pending['id']})
  page.locator('.sf-node[data-id="dhcpv4"]').wait_for(state='visible',timeout=20000)
  check(page.locator('.sf-node[data-id="dhcpv4"]').count()==1,'Re-enabled DHCPv4 is restored automatically without page reload')
  # The AI node must be added/removed ONLY by the genuine provider registry.
  ss=req('snapshot')
  provider={'id':'flow-qualification-local','kind':'ollama','base_url':'http://127.0.0.1:11434','model':'lab-test','allow_insecure_http':True}
  req('providers','PUT',{'expected_generation':ss['generation'],'providers':[provider]})
  page.locator('.sf-node[data-id="ai"]').wait_for(state='visible',timeout=20000)
  check('unverified' in page.locator('.sf-node[data-id="ai"]').text_content().lower(),'Real configured AI provider appears but is NOT misreported as running')
  check(page.locator('.sf-edge title').filter(has_text='ai → firewall').count()==0,'No fabricated AI enforcement edge before an activated provider action')
  ss=req('snapshot')
  req('providers','PUT',{'expected_generation':ss['generation'],'providers':[]})
  page.locator('.sf-node[data-id="ai"]').wait_for(state='detached',timeout=20000)
  check(page.locator('.sf-node[data-id="ai"]').count()==0,'Removed provider disappears from live graph without reload')
  check(not errors,'Browser has no JavaScript page errors: '+str(errors))
  browser.close()
 check(req('services')['dhcpv4']['enabled'] is True,'Real API confirms restored DHCPv4 configuration')
finally:
 p.terminate()
 try:p.wait(timeout=6)
 except subprocess.TimeoutExpired:p.kill()
 work.cleanup()
print('BROWSER-LAB RESULTS:',json.dumps({'checks':len(checks),'failed':0,'compiled_controller':'source17 baseline; patched assets override only','live_enforcement':False},indent=2))
