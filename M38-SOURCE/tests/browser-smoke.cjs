// Run with: NODE_PATH=/path/to/playwright/node_modules node tests/browser-smoke.cjs
// This test uses an explicit local mock model and never changes host networking.
const fs=require('fs'),path=require('path'),os=require('os'),http=require('http'),{spawn,spawnSync}=require('child_process');
const {chromium}=require('playwright');
const root=path.resolve(__dirname,'..'),work=fs.mkdtempSync(path.join(root,'.validation-ui-'));
const executable=process.env.AEGIS_BINARY||path.join(root,'target/debug/aegis');
const results=[],errors=[];let service,browser;
function assert(ok,name){if(!ok)throw new Error(name);results.push({test:name,result:'PASS'});}
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
async function freePort(){const s=http.createServer();await new Promise(r=>s.listen(0,'127.0.0.1',r));const port=s.address().port;await new Promise(r=>s.close(r));return port;}
(async()=>{
  const init=spawnSync(executable,['init','--state-dir',work],{encoding:'utf8'});if(init.status!==0)throw new Error(init.stderr);
  const token=fs.readFileSync(path.join(work,'token'),'utf8').trim();const port=await freePort();
  let mockRequests=0;
  const mock=http.createServer((req,res)=>{let body='';req.on('data',b=>body+=b);req.on('end',()=>{try{
    const data=JSON.parse(body),context=JSON.parse(data.messages.find(x=>x.role==='user').content);mockRequests++;
    const evidence=context.untrusted_evidence;
    const proposal={id:'mock-only',policy_revision:context.policy.revision,action:'block_destination',target:evidence[0].dst_ip,duration_seconds:60,reason:'Explicit browser test fixture: scoped local model response',evidence_ids:evidence.slice(0,2).map(e=>e.id),zone:'lan'};
    const value=JSON.stringify({done:true,done_reason:'stop',message:{role:'assistant',content:JSON.stringify(proposal)}});res.writeHead(200,{'Content-Type':'application/json'});res.end(value);
  }catch(e){res.writeHead(400);res.end('bad test request');}});});
  await new Promise(r=>mock.listen(0,'127.0.0.1',r));
  service=spawn(executable,['serve','--state-dir',work,'--listen',`127.0.0.1:${port}`],{cwd:root,stdio:['ignore','pipe','pipe']});let serviceLog='';service.stdout.on('data',b=>serviceLog+=b);service.stderr.on('data',b=>serviceLog+=b);
  const base=`http://127.0.0.1:${port}`;
  let ready=false;for(let i=0;i<100;i++){try{if((await fetch(base+'/healthz')).ok){ready=true;break;}}catch{}await sleep(100);}assert(ready,'Management service starts');
  async function api(p,method='GET',body){const r=await fetch(base+'/api'+p,{method,headers:{Authorization:`Bearer ${token}`,'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined});const data=await r.json();if(!r.ok)throw new Error(JSON.stringify(data));return data;}
  browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH||'/usr/bin/chromium',headless:true,args:['--no-sandbox']});
  const page=await browser.newPage({viewport:{width:1440,height:1000}});page.on('pageerror',e=>errors.push(e.message));page.on('console',m=>{if(m.type()==='error')errors.push(m.text());});
  async function go(name){if(page.viewportSize().width<=900)await page.locator('#menu-toggle').click();const button=page.locator(`nav [data-page="${name}"]`).first();await button.evaluate(e=>{if(e.closest('details'))e.closest('details').open=true;});await button.click();}
  await page.goto(base);await page.getByLabel('Username',{exact:true}).fill('admin');await page.getByLabel('Password',{exact:true}).fill('aegis');await page.getByRole('button',{name:'Open console'}).click();await page.getByRole('heading',{name:'System dashboard'}).waitFor();
  assert(await page.getByText('LAB · NO ENFORCEMENT').isVisible(),'Lab enforcement status is explicit');
  await go('evidence');await page.getByRole('button',{name:'Import lab fixture'}).click();await page.getByText('EXPLICIT LAB FIXTURE:',{exact:false}).first().waitFor();
  assert((await api('/snapshot')).evidence.length===2,'Explicit lab evidence is ingested');
  await go('settings');await page.locator('[name="mode"]').selectOption('assist');await page.getByRole('button',{name:'Stage autonomy policy'}).click();await page.getByRole('button',{name:'Confirm connectivity'}).click();
  await page.waitForFunction(()=>!document.querySelector('[data-action="confirm"]'));assert((await api('/policy')).ai.mode==='assist','Autonomy policy is staged and confirmed');
  await go('firewall');await page.getByRole('button',{name:'Add filter rule'}).click();await page.getByLabel('Rule name').fill('Browser validation rule');await page.getByLabel('Source CIDR or @address-list').fill('192.168.50.0/24');await page.getByLabel('Destination CIDR or @address-list').fill('203.0.113.10/32');await page.getByLabel('Incoming interface').selectOption('lan0');await page.getByLabel('Outgoing interface').selectOption('wan0');await page.getByLabel('Destination ports (comma separated)').fill('443');await page.getByRole('button',{name:'Add & stage policy'}).click();await page.getByRole('button',{name:'Confirm connectivity'}).click();await page.waitForFunction(()=>!document.querySelector('[data-action="confirm"]'));
  assert((await api('/firewall')).ruleset.includes('203.0.113.10/32'),'Manual UI rule reaches real compiler');
  await go('providers');await page.getByRole('button',{name:'Add provider'}).click();await page.getByLabel('Provider ID').fill('browser-mock');await page.getByLabel('API base URL').fill(`http://127.0.0.1:${mock.address().port}`);await page.getByLabel('Model ID',{exact:true}).fill('test-fixture');await page.getByLabel('Explicitly allow unencrypted HTTP',{exact:false}).check();await page.getByRole('button',{name:'Save provider'}).click();await page.getByRole('heading',{name:'browser-mock'}).waitFor();
  await page.getByRole('button',{name:'Analyze',exact:true}).click();await page.getByRole('button',{name:'Run analysis',exact:true}).click();await page.getByRole('heading',{name:'Defense queue'}).waitFor({timeout:15000});
  await page.getByRole('button',{name:'Activate',exact:true}).waitFor({timeout:15000});assert(mockRequests===1,'Isolated worker calls configured model endpoint exactly once');
  await page.getByRole('button',{name:'Activate',exact:true}).click();await page.getByRole('button',{name:'Withdraw',exact:true}).waitFor();assert((await api('/snapshot')).active_actions.length===1,'Reviewed proposal activates bounded lab defense');
  await page.getByRole('button',{name:'Give feedback',exact:true}).click();await page.getByLabel('Context',{exact:true}).fill('Verified false positive in explicit browser fixture');await page.getByRole('button',{name:'Save correction'}).click();await page.getByText('No active containment',{exact:true}).waitFor();assert((await api('/snapshot')).active_actions.length===0,'False-positive feedback withdraws action');
  await go('learning');assert(await page.getByText('Verified false positive in explicit browser fixture',{exact:true}).isVisible(),'Learning view shows verified feedback');
  const out=path.join(root,'.validation');fs.mkdirSync(out,{recursive:true});await go('overview');await page.screenshot({path:path.join(out,'console-desktop.png'),fullPage:true});
  for(const nav of ['firewall','network','defense','evidence','learning','providers','audit','settings']){await go(nav);await sleep(80);assert(await page.locator('#workspace h1').count()===1,`${nav} workspace renders`);}
  await page.setViewportSize({width:390,height:844});await go('overview');await page.screenshot({path:path.join(out,'console-mobile.png'),fullPage:true});
  const overflow=await page.evaluate(()=>document.documentElement.scrollWidth>window.innerWidth+1);assert(!overflow,'Mobile layout does not overflow page width');
  assert(errors.length===0,'Browser runtime and CSP checks have no errors');
  const report={generated_at:new Date().toISOString(),browser:'Chromium headless',model:'Explicit local protocol fixture; no real LLM quality claim',live_enforcement:false,results,console_errors:errors};fs.writeFileSync(path.join(out,'browser-results.json'),JSON.stringify(report,null,2));
  console.log(JSON.stringify({passed:results.length,failed:0,report:'.validation/browser-results.json'},null,2));
  await browser.close();browser=null;service.kill('SIGINT');await new Promise(r=>mock.close(r));
})().catch(async e=>{console.error(e.stack);if(browser)await browser.close();if(service)service.kill('SIGTERM');process.exitCode=1;}).finally(()=>{setTimeout(()=>process.exit(process.exitCode||0),300);});
