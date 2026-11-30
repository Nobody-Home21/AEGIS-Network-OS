// Core networking service workflows through the real controller and jsdom. This is not pixel,
// responsive geometry, browser CSP, or native dialog verification.
'use strict';
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),http=require('node:http'),{spawn,spawnSync}=require('node:child_process'),{JSDOM,VirtualConsole}=require('jsdom');
const root=path.resolve(__dirname,'..'),binary=process.env.AEGIS_BINARY||path.join(root,'target/debug/aegis'),work=fs.mkdtempSync(path.join(os.tmpdir(),'aegis-m05-dom-')),out=process.env.AEGIS_UI_REPORT_DIR||path.join(root,'.validation','m05-browser');fs.mkdirSync(out,{recursive:true});
const checks=[],errors=[],advancedUiWrites=[];let service,dom,base,token,mobile=false,networkBusyResponses=1,networkReadAttempts=0,rejectNetworkMutation=false,networkMutationAttempts=0;
const delay=ms=>new Promise(r=>setTimeout(r,ms));const check=(value,name)=>{if(!value)throw new Error(name);checks.push({name,result:'PASS'});};
// Record only flag-presence/false booleans from real UI requests; never retain bodies or headers.
function observeAdvancedUiWrite(target,options){
  if(target.pathname!=='/api/advanced'||options?.method!=='PUT')return;
  try{
    const config=JSON.parse(options.body).config;
    advancedUiWrites.push({dhcpv6_present:Object.hasOwn(config,'dhcpv6_enabled'),dhcpv6_false:config.dhcpv6_enabled===false,ra_present:Object.hasOwn(config,'router_advertisements_enabled'),ra_false:config.router_advertisements_enabled===false});
  }catch{advancedUiWrites.push({invalid_body:true});}
}
function explicitDisabledAdvancedUiWrite(){return advancedUiWrites.length===1&&['dhcpv6_present','dhcpv6_false','ra_present','ra_false'].every(key=>advancedUiWrites[0][key]===true);}
async function until(fn,message){for(let n=0;n<150;n++){if(await fn())return;if(errors.length)throw new Error(errors.join('; '));await delay(30);}throw new Error(`${message}; ${dom?.window.document.querySelector('#toast')?.textContent||''}`);}
// Match the product's bounded read-only lock observation; never replay a mutation.
async function api(route,method='GET',body){for(let attempt=0;;attempt++){const r=await fetch(base+'/api'+route,{method,headers:{Authorization:`Bearer ${token}`,'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined});const v=await r.json();if(method==='GET'&&route==='/network'&&r.status===422&&v.error==='network settings are busy; retry'&&attempt<3){await delay(50*(attempt+1));continue;}if(!r.ok)throw new Error(`${route}: ${JSON.stringify(v)}`);return v;}}
(async()=>{
  const init=spawnSync(binary,['init','--state-dir',work],{encoding:'utf8'});if(init.status!==0)throw new Error(init.stderr);token=fs.readFileSync(path.join(work,'token'),'utf8').trim();const listener=http.createServer();await new Promise(r=>listener.listen(0,'127.0.0.1',r));const port=listener.address().port;await new Promise(r=>listener.close(r));base=`http://127.0.0.1:${port}`;service=spawn(binary,['serve','--state-dir',work,'--listen',`127.0.0.1:${port}`],{stdio:'ignore'});await until(async()=>{try{return(await fetch(base+'/healthz')).ok;}catch{return false;}},'Controller startup');
  const html=await(await fetch(base)).text(),script=await(await fetch(base+'/app.js')).text(),css=await(await fetch(base+'/app.css')).text();const virtualConsole=new VirtualConsole();virtualConsole.on('jsdomError',e=>errors.push(e.message));dom=new JSDOM(html,{url:base,runScripts:'outside-only',pretendToBeVisual:true,virtualConsole});const w=dom.window,d=w.document;
  w.structuredClone=structuredClone;w.TextEncoder=TextEncoder;w.TextDecoder=TextDecoder;w.fetch=(url,options)=>{const target=new URL(url,base);observeAdvancedUiWrite(target,options);if(target.pathname==='/api/network'){if(options?.method==='GET'){networkReadAttempts++;if(networkBusyResponses-->0)return Promise.resolve(new Response(JSON.stringify({error:'network settings are busy; retry'}),{status:422,headers:{'Content-Type':'application/json'}}));}if(options?.method==='PUT'){networkMutationAttempts++;if(rejectNetworkMutation){rejectNetworkMutation=false;return Promise.resolve(new Response(JSON.stringify({error:'network settings are busy; retry'}),{status:422,headers:{'Content-Type':'application/json'}}));}}}return fetch(target,options);};w.setInterval=()=>1;w.matchMedia=()=>({matches:mobile});w.HTMLDialogElement.prototype.showModal=function(){this.setAttribute('open','');};w.HTMLDialogElement.prototype.close=function(){this.removeAttribute('open');this.dispatchEvent(new w.Event('close'));};w.eval(await(await fetch(base+'/security-ui.js')).text());w.eval(script);
  const one=s=>{const e=d.querySelector(s);if(!e)throw new Error(`Missing control ${s}`);return e;},click=async s=>{one(s).click();await Promise.resolve();},fill=(s,v)=>{one(s).value=String(v);one(s).dispatchEvent(new w.Event('input',{bubbles:true}));one(s).dispatchEvent(new w.Event('change',{bubbles:true}));},tick=(s,value=true)=>{one(s).checked=value;one(s).dispatchEvent(new w.Event('change',{bubbles:true}));},submit=s=>one(s).dispatchEvent(new w.Event('submit',{bubbles:true,cancelable:true})),nav=async(page,tab)=>await click(`nav [data-page="${page}"]${tab?`[data-tab="${tab}"]`:''}`),text=()=>one('#workspace').textContent;
  async function networkConfirm(){await until(()=>d.querySelector('[data-action="network-confirm"]'),'Network stage');await click('[data-action="network-confirm"]');await until(()=>!d.querySelector('[data-action="network-confirm"]'),'Network confirmation UI');if((await api('/network')).pending)throw new Error('Network confirmation did not reach the controller');}
  async function policyConfirm(){await until(()=>d.querySelector('[data-action="confirm"]'),'Policy stage');await click('[data-action="confirm"]');await until(async()=>!(await api('/snapshot')).pending_policy&&!d.querySelector('[data-action="confirm"]'),'Policy confirmation');}
  fill('#password','aegis');submit('#login-form');await until(()=>!one('#app').hidden&&text().includes('System dashboard'),'Login');
  await nav('services');await until(()=>d.querySelector('[data-observed-service="management-ssh"]'),'Default service inventory');
  const serviceCells=id=>[...one(`[data-observed-service="${id}"]`).querySelectorAll('td')].map(cell=>cell.textContent.trim());
  check(serviceCells('management-ssh')[1]==='No'&&serviceCells('management-ssh')[2]==='No'&&serviceCells('management-ssh')[3]==='disabled','Disabled SSH remains visible without inventing configured keys or a running server');
  check(['time','routing','ha','logging'].every(key=>serviceCells('optional-'+key)[1]==='No'&&serviceCells('optional-'+key)[2]==='No'&&serviceCells('optional-'+key)[3]==='disabled'),'Untouched optional singleton services are unconfigured and disabled');
  check(serviceCells('management')[0]==='Management console/API','Authenticated lab management does not imply an observed HTTPS transport');
  await nav('routes');check(text().includes('Kernel routes unavailable'),'Routes page distinguishes lab intent from actual kernel observations');await nav('neighbors');check(text().includes('Neighbor observations unavailable'),'Neighbors page does not invent host observations');
  const initial=await api('/network'),lan=initial.config.interfaces.find(i=>i.role==='lan');
  await nav('routes');await click('[data-action="route-add"]');fill('#route-form [name="destination"]','10.20.0.0/16');fill('#route-form [name="interface_id"]',lan.id);fill('#route-form [name="metric"]',150);submit('#route-form');await networkConfirm();
  let n=await api('/network'),route=n.config.routes.find(r=>r.destination==='10.20.0.0/16');check(route&&route.interface_id===lan.id&&route.metric===150,'Static route form persists a typed stable-interface route');
  await click(`[data-action="route-toggle"][data-id="${route.id}"]`);await networkConfirm();check((await api('/network')).config.routes.find(r=>r.id===route.id).enabled===false,'Route disable uses the guarded network transaction');
  await click(`[data-action="route-toggle"][data-id="${route.id}"]`);await networkConfirm();
  await click('[data-action="route-add"]');fill('#route-form [name="destination"]','2001:db8:dead::/48');fill('#route-form [name="kind"]','blackhole');fill('#route-form [name="metric"]',200);submit('#route-form');await networkConfirm();n=await api('/network');const discard=n.config.routes.find(r=>r.kind==='blackhole');check(discard?.gateway===null&&discard?.interface_id===null,'IPv6 discard route clears nexthop and interface fields');
  await nav('bridges');await click('[data-action="add-link"][data-id="bridge"]');fill('#link-form [name="name"]','br-core');tick(`#link-form [name="members"][value="${lan.id}"]`);fill('#link-form [name="transfer"]',lan.id);tick('#link-form [name="bridge_vlan_enabled"]');submit('#link-form');await networkConfirm();
  n=await api('/network');const bridge=n.config.interfaces.find(i=>i.name==='br-core');check(bridge?.bridge_vlan.ports[0].mode==='access'&&bridge.bridge_vlan.ports[0].pvid===1&&bridge.bridge_vlan.router.pvid===1,'Bridge form records explicit access-port and router PVID membership');check(n.config.routes.find(r=>r.id===route.id).interface_id===bridge.id,'Moving L3 to a bridge migrates route stable-interface references');
  await click(`[data-action="edit-link"][data-id="${bridge.id}"]`);fill('#link-form [name="bridge_router_pvid"]','');submit('#link-form');await until(()=>one('#toast').classList.contains('error')&&one('#toast').textContent.includes('PVID'),'Missing management router PVID rejected');check((await api('/network')).config.interfaces.find(i=>i.id===bridge.id).bridge_vlan.router.pvid===1,'Rejected filtering change preserves existing management membership');one('#modal').close();
  await click(`[data-action="delete-link"][data-id="${bridge.id}"]`);fill('#remove-link-form [name="transfer"]',lan.id);submit('#remove-link-form');await networkConfirm();n=await api('/network');check(n.config.routes.find(r=>r.id===route.id).interface_id===lan.id,'Bridge removal returns route references with L3 addressing');
  await nav('dns');await click('[data-action="dns-record"]');fill('#dns-record-form [name="name"]','core-host.home.arpa');fill('#dns-record-form [name="address"]','192.168.0.10');submit('#dns-record-form');await networkConfirm();
  for(const [kind,values] of [
    ['aliases',{name:'core-alias.home.arpa',target:'core-host.home.arpa'}],
    ['ptr_records',{address:'192.168.0.10',target:'core-host.home.arpa'}],
    ['srv_records',{name:'_https._tcp.home.arpa',target:'core-host.home.arpa',port:8443,priority:10,weight:20}],
    ['txt_records',{name:'core-text.home.arpa',text:'<script>window.injection=true</script> "quoted"'}]
  ]){await click(`[data-action="dns-extra"][data-kind="${kind}"]`);for(const [name,value] of Object.entries(values))fill(`#dns-extra-form [name="${name}"]`,value);submit('#dns-extra-form');await networkConfirm();check((await api('/services')).dns[kind].length===1,`${kind} form reaches typed service configuration`);}
  check(!d.querySelector('#workspace script')&&w.injection===undefined&&text().includes('<script>window.injection=true</script>'),'DNS TXT content renders as escaped data');
  await click('[data-action="dns-forward"]');fill('#dns-forward-form [name="domain"]','corp.example');fill('#dns-forward-form [name="servers"]','192.0.2.53');tick('#dns-forward-form [name="allow_private_answers"]');submit('#dns-forward-form');await networkConfirm();check((await api('/services')).dns.forward_zones[0].allow_private_answers===true,'Conditional forwarding saves an explicit private-answer exception');
  await click('[data-action="dns-config"]');check(one('#dns-form [name="dnssec"]').disabled,'Unobserved DNSSEC support cannot be enabled through the UI');tick('#dns-form [name="enabled"]',false);tick('#dns-form [name="client_enabled"]',true);submit('#dns-form');await networkConfirm();let services=await api('/services');check(!services.dns.enabled&&services.dns.client_enabled&&services.system_dns.mode==='dedicated','Router resolution remains enabled when LAN DNS serving is disabled');check(services.system_dns.dhcp_lease_name_sharing===false&&text().includes('dynamic DHCP lease names'),'Dedicated resolver discloses dynamic-name sharing limitation');
  await click('[data-action="dns-config"]');tick('#dns-form [name="enabled"]',true);submit('#dns-form');await networkConfirm();check((await api('/services')).system_dns.mode==='shared','Re-enabling LAN DNS returns to a shared resolver');
  await nav('dhcp');const pools=(await api('/services')).dhcp;check(pools.length>0,'Fresh lab policy contains an editable DHCP pool');await click('[data-action="dhcp-pool"][data-id="0"]');fill('#dhcp-form [name="domain_name"]','clients.home.arpa');fill('#dhcp-form [name="ntp_servers"]','192.168.0.2');fill('#dhcp-form [name="classless_routes"]','10.90.0.0/16 via 192.168.0.2');submit('#dhcp-form');await networkConfirm();const pool=(await api('/services')).dhcp[0];check(pool.domain_name==='clients.home.arpa'&&pool.ntp_servers[0]==='192.168.0.2'&&pool.classless_routes[0].destination==='10.90.0.0/16','DHCP domain, NTP, and classless-route options persist through the real API');
  const retainedV4=JSON.stringify({pools:(await api('/services')).dhcp,reservations:(await api('/services')).dhcp_reservations});
  check(one('nav [data-page="dhcp"]').textContent.includes('DHCPv4')&&one('nav [data-page="dhcpv6"]').textContent.includes('DHCPv6'),'DHCPv4 and DHCPv6 have independent navigation pages');
  await click('[data-action="dhcpv4-toggle"]');await networkConfirm();services=await api('/services');
  check(services.dhcpv4.enabled===false&&services.dhcpv4.state==='disabled','DHCPv4 disable is persisted and does not report a running server');
  check(JSON.stringify({pools:services.dhcp,reservations:services.dhcp_reservations})===retainedV4,'Disabling DHCPv4 retains customized pools and reservations');
  check(services.dhcpv6.enabled===false&&services.router_advertisements.enabled===false,'Disabling DHCPv4 does not enable IPv6 services');
  await click('[data-action="dhcpv4-toggle"]');await networkConfirm();
  check((await api('/services')).dhcpv4.enabled===true&&JSON.stringify({pools:(await api('/services')).dhcp,reservations:(await api('/services')).dhcp_reservations})===retainedV4,'Re-enabling DHCPv4 restores the retained service configuration');
  const ipv6Network=await api('/network'),ipv6Lan=ipv6Network.config.interfaces.find(i=>i.id===lan.id);ipv6Lan.ipv4_mode='static';ipv6Lan.fallback_address=null;ipv6Lan.addresses=[...(await api('/snapshot')).policy.interfaces.find(i=>i.name===lan.name).addresses,'2001:db8:70::1/64'];
  const ipv6Stage=await api('/network','PUT',{expected_revision:ipv6Network.config.revision,config:ipv6Network.config});await api('/network/confirm','POST',{id:ipv6Stage.commit_id});
  await nav('network');await click('#refresh');await until(()=>text().includes('2001:db8:70::1/64'),'IPv6 interface setup');
  await nav('dhcpv6');await click('[data-action="dhcpv6-entry"]');await until(()=>d.querySelector('#dhcpv6-entry-form'),'IPv6 entry editor');
  check(!one('#dhcpv6-entry-form [name="enabled"]').checked,'New optional IPv6 service entries start disabled');
  fill('#dhcpv6-entry-form [name="interface"]',lan.name);fill('#dhcpv6-entry-form [name="mode"]','stateful');fill('#dhcpv6-entry-form [name="lease_seconds"]',3600);fill('#dhcpv6-entry-form [name="dns_servers"]','2001:db8:70::53');submit('#dhcpv6-entry-form');await networkConfirm();
  let advanced=(await api('/snapshot')).policy.advanced;
  services=await api('/services');
  const retainedV6Facts=Object.fromEntries([...one('[data-service-status="dhcpv6"]').querySelectorAll('.fact-row')].map(row=>[row.querySelector('span').textContent,row.querySelector('strong').textContent]));
  check(advanced.ipv6.length===1&&!advanced.ipv6[0].enabled&&!advanced.dhcpv6_enabled&&!advanced.router_advertisements_enabled&&services.dhcpv6.configured&&!services.dhcpv6.eligible&&retainedV6Facts.Configured==='Yes'&&retainedV6Facts['Configured interfaces']===lan.name&&retainedV6Facts['Enabled interface entries']==='None','Saving an IPv6 configuration does not implicitly enable DHCPv6 or router advertisements');
  async function seedLegacyDisabledIpv6(interval){
    // Supported lab-only whole-policy mutation intentionally creates the historical omitted shape.
    // The protected Advanced mutation preserves current intent and cannot create this legacy seed.
    if((await api('/firewall')).live_enforcement!==false)throw new Error('Legacy policy fixture requires the lab controller');
    const snapshot=await api('/snapshot'),policy=structuredClone(snapshot.policy),config=policy.advanced;
    delete config.dhcpv6_enabled;delete config.router_advertisements_enabled;config.ipv6[0].enabled=false;config.ipv6[0].ra_interval=interval;
    const staged=await api('/policy','PUT',{expected_revision:snapshot.policy.revision,policy});
    await api('/policy/confirm','POST',{id:staged.commit_id});
    await nav('dhcpv6');await click('#refresh');
    await until(()=>{const toggle=d.querySelector('[data-action="dhcpv6-entry-toggle"][data-id="0"]');return toggle?.textContent==='Enable entry'&&toggle.closest('tr').textContent.includes(`RA interval ${interval} s`);},'Distinct retained legacy IPv6 entry refresh');
    const saved=(await api('/snapshot')).policy.advanced;
    if(Object.hasOwn(saved,'dhcpv6_enabled')||Object.hasOwn(saved,'router_advertisements_enabled'))throw new Error('Legacy fixture did not retain omitted service switches');
    if(saved.ipv6[0]?.enabled!==false||saved.ipv6[0]?.ra_interval!==interval)throw new Error('Legacy fixture did not retain the distinct disabled entry');
    advancedUiWrites.length=0;
  }
  await seedLegacyDisabledIpv6(201);
  await click('[data-action="dhcpv6-entry"][data-id="0"]');await until(()=>d.querySelector('#dhcpv6-entry-form'),'Legacy IPv6 edit');
  tick('#dhcpv6-entry-form [name="enabled"]');submit('#dhcpv6-entry-form');await networkConfirm();
  let legacySaved=(await api('/snapshot')).policy.advanced;
  check(explicitDisabledAdvancedUiWrite()&&legacySaved.ipv6[0].enabled&&legacySaved.dhcpv6_enabled===false&&legacySaved.router_advertisements_enabled===false,'Guided legacy IPv6 edit explicitly sends and preserves both independent disabled services');
  await seedLegacyDisabledIpv6(202);await nav('advanced');
  await click('[data-action="advanced-section"][data-id="ipv6"]');await until(()=>d.querySelector('#advanced-section-form'),'Legacy IPv6 JSON section');
  const sectionRows=structuredClone((await api('/snapshot')).policy.advanced.ipv6);sectionRows[0].enabled=true;
  fill('#advanced-section-form [name="config"]',JSON.stringify(sectionRows));submit('#advanced-section-form');await networkConfirm();
  legacySaved=(await api('/snapshot')).policy.advanced;
  check(explicitDisabledAdvancedUiWrite()&&legacySaved.ipv6[0].enabled&&legacySaved.dhcpv6_enabled===false&&legacySaved.router_advertisements_enabled===false,'IPv6 section JSON edit explicitly sends and preserves omitted legacy service intent');
  await seedLegacyDisabledIpv6(203);await nav('advanced');
  await click('[data-action="security-expert"][data-id="advanced"]');await until(()=>d.querySelector('#security-expert'),'Legacy full Advanced JSON editor');
  const fullLegacy=structuredClone((await api('/snapshot')).policy.advanced);fullLegacy.ipv6[0].enabled=true;
  fill('#security-expert [name="config"]',JSON.stringify(fullLegacy));submit('#security-expert');await networkConfirm();
  legacySaved=(await api('/snapshot')).policy.advanced;
  check(explicitDisabledAdvancedUiWrite()&&legacySaved.ipv6[0].enabled&&legacySaved.dhcpv6_enabled===false&&legacySaved.router_advertisements_enabled===false,'Full Advanced JSON edit explicitly sends and preserves absent legacy service switches');
  await nav('dhcpv6');await click('[data-action="dhcpv6-entry-toggle"][data-id="0"]');await networkConfirm();
  await click('[data-action="dhcpv6-entry-toggle"][data-id="0"]');await networkConfirm();
  check((await api('/snapshot')).policy.advanced.ipv6[0].enabled&&!(await api('/services')).dhcpv6.enabled,'Enabling an IPv6 interface entry preserves the independent server switch');
  await click('[data-action="dhcpv6-controls"]');await until(()=>d.querySelector('#dhcpv6-services-form'),'IPv6 service controls');tick('#dhcpv6-services-form [name="dhcpv6_enabled"]');tick('#dhcpv6-services-form [name="router_advertisements_enabled"]');submit('#dhcpv6-services-form');await networkConfirm();services=await api('/services');
  check(services.dhcpv6.enabled&&services.dhcpv4.enabled&&services.router_advertisements.enabled,'DHCPv4, DHCPv6 and router advertisements keep independent enabled state');
  check(services.dhcpv6.state==='not_observed'&&!services.dhcpv6.running&&one('[data-service-status="dhcpv6"]').textContent.includes('Not observed'),'Lab DHCPv6 status does not invent a native running process');
  const retainedV6=JSON.stringify((await api('/snapshot')).policy.advanced.ipv6);
  await click('[data-action="dhcpv6-controls"]');await until(()=>d.querySelector('#dhcpv6-services-form'),'IPv6 disable controls');tick('#dhcpv6-services-form [name="dhcpv6_enabled"]',false);submit('#dhcpv6-services-form');await networkConfirm();services=await api('/services');
  check(!services.dhcpv6.enabled&&services.router_advertisements.enabled&&services.dhcpv4.enabled,'DHCPv6 can be disabled independently of router advertisements and DHCPv4');
  check(JSON.stringify((await api('/snapshot')).policy.advanced.ipv6)===retainedV6,'Disabling DHCPv6 preserves IPv6 interface modes and advanced options');
  await nav('services');await until(()=>text().includes('Automatic signature updates'),'Service inventory loaded');
  check(Boolean(d.querySelector('[data-observed-service="dhcpv4"]'))&&Boolean(d.querySelector('[data-observed-service="dhcpv6"]'))&&text().includes('Configured')&&text().includes('Observed state'),'Unified service inventory separates configuration from observed runtime state');
  await nav('routes');await click(`[data-action="route-delete"][data-id="${discard.id}"]`);await networkConfirm();check(!(await api('/network')).config.routes.some(r=>r.id===discard.id),'Route removal is reflected in persisted configuration');
  await nav('dns');await click('[data-action="dns-extra"][data-kind="txt_records"][data-id="0"]');
  const changed=await api('/services');changed.dns.txt_records[0].text='concurrent-current-value';
  const staged=await api('/services','PUT',{expected_revision:changed.policy_revision,dns:changed.dns,dhcp:changed.dhcp,dhcp_reservations:changed.dhcp_reservations});
  await api('/network/confirm','POST',{id:staged.commit_id});await click('#refresh');await until(()=>text().includes('concurrent-current-value'),'Refresh of concurrent configuration');
  fill('#dns-extra-form [name="text"]','stale-editor-value');submit('#dns-extra-form');await until(()=>one('#toast').classList.contains('error')&&one('#toast').textContent.includes('Configuration changed'),'Stale indexed editor rejection');
  check((await api('/services')).dns.txt_records[0].text==='concurrent-current-value','An in-flight refresh cannot attach stale indexed DNS edits to a newer revision');one('#modal').close();
  check(errors.length===0,'No JavaScript runtime errors');fs.writeFileSync(path.join(out,'dom-results.json'),JSON.stringify({binary_sha256:require('node:crypto').createHash('sha256').update(fs.readFileSync(binary)).digest('hex'),binary_bytes:fs.statSync(binary).size,checks,errors,scope:'Real local controller and JS DOM; no host enforcement',limitations:['No rendered geometry or pixels','No real browser CSP execution','Native dialog methods are shimmed','One transient network read error is an explicit fixture']},null,2));console.log(JSON.stringify({passed:checks.length,report:path.join(out,'dom-results.json')},null,2));
})().catch(error=>{console.error(error.stack);if(dom)fs.writeFileSync(path.join(out,'dom-failure.txt'),dom.window.document.body.textContent);fs.writeFileSync(path.join(out,'dom-failure-results.json'),JSON.stringify({checks,errors},null,2));process.exitCode=1;}).finally(()=>{if(dom)dom.window.close();if(service)service.kill('SIGTERM');setTimeout(()=>process.exit(process.exitCode||0),100);});
