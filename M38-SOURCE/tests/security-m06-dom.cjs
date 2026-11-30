// End-to-end management workflows with the real controller. DOM execution is
// distinct from pixel layout, browser CSP, and native appliance enforcement.
'use strict';
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),http=require('node:http');
const {spawn,spawnSync}=require('node:child_process'),{JSDOM,VirtualConsole}=require('jsdom');
const root=path.resolve(__dirname,'..'),binary=process.env.AEGIS_BINARY||path.join(root,'target/debug/aegis');
const work=fs.mkdtempSync(path.join(os.tmpdir(),'aegis-m06-ui-'));
const out=process.env.AEGIS_UI_REPORT_DIR||path.join(root,'docs/validation/m06-security-dom');fs.mkdirSync(out,{recursive:true});
const checks=[],errors=[];let service,dom,base,token;
const delay=ms=>new Promise(r=>setTimeout(r,ms));
function check(ok,name,scope='actual_controller_workflow'){if(!ok)throw new Error(name);checks.push({name,result:'PASS',scope});}
async function until(fn,message){for(let n=0;n<240;n++){if(await fn())return;if(errors.length)throw new Error(errors.join('; '));await delay(30);}throw new Error(`${message}: ${dom?.window.document.querySelector('#toast')?.textContent||''}`);}
async function api(route,method='GET',body){for(let attempt=0;attempt<20;attempt++){const r=await fetch(base+'/api'+route,{method,headers:{Authorization:`Bearer ${token}`,'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined});const v=await r.json();if(r.ok)return v;if(method==='GET'&&route==='/network'&&r.status===422&&v.error==='network settings are busy; retry'){await delay(30);continue;}throw new Error(`${route}: ${JSON.stringify(v)}`);}throw new Error(`${route}: read-only status remained busy beyond the polling budget`);}
// The live-only states below are injected into a detached renderer using the
// shipped module and the application's own helpers. They verify presentation,
// not native processes, sockets, kernel ownership, or protocol exchanges.
async function checkNativeServiceRendering(factory,context,policy,services,document){
 const scope='injected_native_observation_rendering',verify=(ok,name)=>check(ok,name,scope);
 const p=structuredClone(policy),core=structuredClone(services);
 p.advanced.wireguard=[{name:'wg-status',enabled:true}];
 p.advanced.tunnels=[{name:'gre-status',kind:'gre',enabled:true}];
 p.advanced.vrfs=[{name:'vrf-status',enabled:true}];
 const state={snapshot:{policy:p},services:core,status:{live_enforcement:false},page:'services',token:'detached-status-fixture'};
 const native={live:false,services:[],interfaces:[]};
 const workspace=factory({...context,state,api:async route=>{
   if(route==='/advanced')return native;
   if(route==='/utm')return {status:{services:[]}};
   if(route==='/ssh')return {service:{state:'not_observed'}};
   throw new Error(`Unexpected detached status request: ${route}`);
 }});
 const panel=document.createElement('section');
 const render=async()=>{await workspace.load();panel.innerHTML=workspace.pages.services();};
 const row=id=>{const found=panel.querySelector(`[data-observed-service="${id}"]`);if(!found)throw new Error(`Missing detached service row: ${id}`);return found;};
 const cells=id=>[...row(id).querySelectorAll('td')].map(cell=>cell.textContent.trim());
 const ids=['kernel-wireguard-0','kernel-tunnels-0','kernel-vrfs-0'];
 await render();
 verify(ids.every(id=>cells(id)[1]==='Yes'&&cells(id)[2]==='Yes'&&cells(id)[3]==='not observed'&&!row(id).querySelector('.badge.good')),'Configured enabled kernel services stay visible without invented lab observations');
 state.status.live_enforcement=true;native.live=true;
 p.advanced.time={enabled:true,servers:[{host:'time.example',nts:true}]};native.services=[{id:'chrony',state:'running',installed:true,pid:4321}];
 native.interfaces=[{name:'wg-status',kind:'wireguard',present:true,owned:true},{name:'gre-status',kind:'gre',present:false,owned:false},{name:'vrf-status',kind:'vrf',present:true,owned:false}];
 await render();
 verify(cells(ids[0])[3]==='present'&&!row(ids[0]).querySelector('.badge.good')&&cells(ids[0])[4].includes('handshakes'),'Owned interface presence does not claim a running VPN or successful traffic');
 verify(cells(ids[1])[3]==='not present','Missing enabled kernel interfaces remain visible as not present');
 verify(cells(ids[2])[3]==='ownership conflict'&&Boolean(row(ids[2]).querySelector('.badge.bad')),'A same-named unowned interface is a visible ownership conflict');
 const inventoryIds=[...panel.querySelectorAll('[data-observed-service]')].map(item=>item.dataset.observedService);
 verify(inventoryIds.length===new Set(inventoryIds).size&&ids.every(id=>inventoryIds.includes(id))&&cells('chrony')[3]==='running','Kernel entries coexist with configured process rows without identifier collisions');
 delete native.interfaces[0].owned;await render();
 verify(cells(ids[0])[3]==='unknown','Incomplete kernel ownership observations remain unknown');
 delete native.interfaces[0].kind;await render();
 verify(cells(ids[0])[3]==='unknown','Missing interface kind is unknown rather than an invented ownership conflict');
 native.interfaces[0]={name:'wg-status',kind:'gre',present:true,owned:true};await render();
 verify(cells(ids[0])[3]==='ownership conflict','An unexpected interface kind cannot satisfy the configured kernel service');
 p.dns.enabled=false;
 for(const key of ['dns_service','dhcpv4','dhcpv6','dhcpv4_relay','dhcpv6_relay'])core[key]={...core[key],configured:true,enabled:false,state:'disabled',unexpected_listener:true,process_listener_present:true,detail:'Configuration retained.'};
 await render();
 verify(['dns','dhcpv4','dhcpv6','dhcpv4_relay','dhcpv6_relay'].every(id=>cells(id)[1]==='Yes'&&cells(id)[2]==='No'&&cells(id)[3]==='unexpected listener'&&row(id).querySelector('.badge.bad')&&cells(id)[4].includes('conflicts')),'Disabled DNS and DHCP-family listeners remain visible as conflicts in the unified inventory');
 core.dhcpv4.unexpected_listener=false;await render();
 verify(cells('dhcpv4')[3]==='disabled'&&!row('dhcpv4').querySelector('.badge.bad'),'A shared relay socket does not invent a disabled local DHCP server conflict');
 p.advanced.tunnels[0].enabled=false;native.interfaces=native.interfaces.filter(item=>item.name!=='gre-status');await render();
 verify(cells(ids[1])[1]==='Yes'&&cells(ids[1])[2]==='No'&&cells(ids[1])[3]==='disabled','Disabled kernel entries retain a separate configured row alongside enabled entries');
 p.advanced.wireguard.push({name:'wg-retained',enabled:false});p.advanced.ipv6=[{interface:'lan-retained',mode:'stateful',enabled:true}];p.advanced.dhcpv6_enabled=false;core.dhcpv6.unexpected_listener=false;await render();
 verify(cells('kernel-wireguard-1')[1]==='Yes'&&cells('kernel-wireguard-1')[2]==='No'&&cells('dhcpv6')[1]==='Yes'&&cells('dhcpv6')[2]==='No'&&cells('dhcpv6')[3]==='disabled'&&p.advanced.ipv6[0].enabled,'Disabled activation retains child configuration in the service inventory');
 p.advanced.wireguard.push({name:'wg-status',enabled:false});await render();
 const retainedIds=[...panel.querySelectorAll('[data-observed-service]')].map(item=>item.dataset.observedService);
 verify(retainedIds.length===new Set(retainedIds).size&&cells('kernel-wireguard-2')[3]==='disabled','A retained disabled duplicate name has its own row and cannot borrow active sibling state');
 native.live=false;delete native.interfaces;await render();
 verify([ids[0],ids[2]].every(id=>cells(id)[3]==='unknown'),'Unavailable live kernel observations retain enabled entries with unknown status');
}
(async()=>{
 const initialized=spawnSync(binary,['init','--state-dir',work],{encoding:'utf8'});if(initialized.status)throw new Error(initialized.stderr);token=fs.readFileSync(path.join(work,'token'),'utf8').trim();
 const listener=http.createServer();await new Promise(r=>listener.listen(0,'127.0.0.1',r));const port=listener.address().port;await new Promise(r=>listener.close(r));base=`http://127.0.0.1:${port}`;
 service=spawn(binary,['serve','--state-dir',work,'--listen',`127.0.0.1:${port}`],{stdio:'ignore'});
 await until(async()=>{try{return(await fetch(base+'/healthz')).ok;}catch{return false;}},'Controller startup');
 const [html,script,security]=await Promise.all(['','/app.js','/security-ui.js'].map(async route=>(await fetch(base+route)).text()));
 const virtualConsole=new VirtualConsole();virtualConsole.on('jsdomError',e=>errors.push(e.message));dom=new JSDOM(html,{url:base,runScripts:'outside-only',pretendToBeVisual:true,virtualConsole});
 const w=dom.window,d=w.document;w.structuredClone=structuredClone;w.TextEncoder=TextEncoder;w.TextDecoder=TextDecoder;w.fetch=(url,options)=>fetch(new URL(url,base),options);w.setInterval=()=>1;w.matchMedia=()=>({matches:false});
 w.HTMLDialogElement.prototype.showModal=function(){this.setAttribute('open','');};w.HTMLDialogElement.prototype.close=function(){this.removeAttribute('open');this.dispatchEvent(new w.Event('close'));};w.eval(security);
 const securityFactory=w.createSecurityWorkspace;let securityContext;w.createSecurityWorkspace=context=>{securityContext=context;return securityFactory(context);};w.eval(script);
 const one=selector=>{const e=d.querySelector(selector);if(!e)throw new Error(`Missing ${selector}`);return e;};
 const click=s=>one(s).click(),fill=(s,v)=>{one(s).value=String(v);one(s).dispatchEvent(new w.Event('input',{bubbles:true}));one(s).dispatchEvent(new w.Event('change',{bubbles:true}));};
 const tick=(s,v=true)=>{one(s).checked=v;one(s).dispatchEvent(new w.Event('change',{bubbles:true}));};const submit=s=>one(s).dispatchEvent(new w.Event('submit',{bubbles:true,cancelable:true}));
 const text=()=>one('#workspace').textContent,nav=page=>click(`nav [data-page="${page}"]`);
 async function confirm(){await until(()=>d.querySelector('[data-action="confirm"]'),'Staged policy');click('[data-action="confirm"]');await until(async()=>!(await api('/snapshot')).pending_policy&&!d.querySelector('[data-action="confirm"]'),'Policy confirmation');}
 async function networkConfirm(){await until(()=>d.querySelector('[data-action="network-confirm"]'),'Staged network');click('[data-action="network-confirm"]');await until(async()=>!(await api('/network')).pending&&!d.querySelector('[data-action="network-confirm"]'),'Network confirmation');}
 fill('#password','aegis');submit('#login-form');await until(()=>!one('#app').hidden&&text().includes('System dashboard'),'Login');
 const initial=(await api('/snapshot')).policy,wan=initial.interfaces.find(i=>i.zone==='wan'),lan=initial.interfaces.find(i=>i.zone==='lan');
 check(Boolean(w.createSecurityWorkspace),'Security module is loaded by the actual server');
 await checkNativeServiceRendering(securityFactory,securityContext,initial,await api('/services'),d);
 nav('geo');await until(()=>text().includes('No database selected'),'Geo status');check(text().includes('All countries are allowed by default'),'Default country policy is explicitly allow');
 click('[data-action="geo-upload"]');const csv='"16777216","16777471","US","United States"\n"16777472","16777727","GB","United Kingdom"\n"16777728","16777983","FR","France"\n';
 const file=new File([csv],'operator-selected-country-file.csv',{type:'text/csv'});Object.defineProperty(one('#geo-upload-form [name="file"]'),'files',{value:[file],configurable:true});submit('#geo-upload-form');
 await until(()=>text().includes('United States')&&!one('#modal').hasAttribute('open'),'Country import');
 check(!(await api('/snapshot')).policy.geo.database_sha256,'Uploading does not silently activate a country database');
 check(d.querySelectorAll('[name="country_selection"]').length===3,'Parsed country names and bulk selectors appear');
 fill('#geo-search','United');click('[data-action="geo-select-all"]');check([...d.querySelectorAll('[name="country_selection"]:checked')].length===2,'Country search limits bulk selection to visible countries');
 click('[data-action="geo-block-selected"]');check(text().includes('Block selected · disabled'),'Draft badges distinguish selected blocks from disabled enforcement');
 click('[data-action="geo-wan-scopes"]');tick('#geo-policy [name="enabled"]');submit('#geo-policy');await confirm();
 let geo=await api('/geo');check(geo.config.enabled&&geo.config.blocked_countries.join(',')==='GB,US','Country multi-selection reaches persisted policy');
 check(geo.config.scopes.length===4&&geo.config.scopes.some(s=>s.chain==='output'),'WAN preset includes routed, appliance, and proxy output paths');
 check(geo.countries.filter(c=>c.status==='blocked').length===2&&text().includes('Blocked'),'Observed country badges agree with policy');
 const ipv4Digest=geo.config.database_sha256;click('[data-action="geo-upload"]');fill('#geo-upload-form [name="family"]','ipv6');const v6start=42540766411282592856903984951653826560n;
 const v6file=new File([`"${v6start}","${v6start+255n}","US","United States"\n"${v6start+256n}","${v6start+511n}","GB","United Kingdom"\n`],'selected-ipv6.csv',{type:'text/csv'});Object.defineProperty(one('#geo-upload-form [name="file"]'),'files',{value:[v6file],configurable:true});submit('#geo-upload-form');await until(()=>!one('#modal').hasAttribute('open')&&text().includes('IPV6 · Enabled'),'IPv6 draft upload');
 submit('#geo-policy');await confirm();geo=await api('/geo');check(geo.config.database_sha256===ipv4Digest&&geo.coverage.ipv4&&geo.coverage.ipv6,'IPv6 upload preserves IPv4 and activates both families');check(geo.countries.filter(c=>c.status==='blocked').length===2&&geo.countries.find(c=>c.code==='US').range_count===2,'Shared country choices and badges include both databases');
 tick('[name="country_selection"][value="US"]');click('[data-action="geo-allow-selected"]');submit('#geo-policy');await confirm();check((await api('/geo')).config.blocked_countries.join(',')==='GB','Selected country can be allowed independently');
 const orphanCsv='100,199,CA,Canada\n',orphanUpload=await api('/updates/upload','POST',{expected_bytes:Buffer.byteLength(orphanCsv)});await api('/updates/chunk','POST',{id:orphanUpload.id,offset:0,data_hex:Buffer.from(orphanCsv).toString('hex')});const orphan=await api('/geo/import','POST',{upload_id:orphanUpload.id,family:'ipv4'});
 click('#refresh');await until(()=>d.querySelector(`[data-action="geo-delete"][data-id="${orphan.database.sha256}"]`),'Stored database list');
 check(one(`[data-action="geo-delete"][data-id="${ipv4Digest}"]`).disabled,'Selected country database cannot be removed from the UI');
 click(`[data-action="geo-delete"][data-id="${orphan.database.sha256}"]`);submit('#geo-delete-form');await until(()=>!one('#modal').hasAttribute('open')&&!d.querySelector(`[data-action="geo-delete"][data-id="${orphan.database.sha256}"]`),'Unused database removal');
 check(!(await api('/geo')).stored_databases.some(db=>db.sha256===orphan.database.sha256),'Unselected uploaded database is removed through the authenticated API');
 nav('qos');click('[data-action="qos-link"]');fill('#qos-link-form [name="interface"]',wan.name);check(one('#qos-link-form [name="default_class"]').value==='2','Queue form uses a valid nonreserved default class');submit('#qos-link-form');await confirm();
 click('[data-action="qos-rule"]');fill('#qos-rule-form [name="id"]','interactive-web');fill('#qos-rule-form [name="protocol"]','tcp');fill('#qos-rule-form [name="destination_port"]','443');fill('#qos-rule-form [name="set_dscp"]','46');tick('#qos-rule-form [name="save_connection_mark"]');submit('#qos-rule-form');await confirm();
 click('[data-action="qos-toggle"]');await confirm();let qos=(await api('/snapshot')).policy.qos;check(qos.enabled&&qos.links[0].classes[0].fq_codel.ecn,'Queue link and ECN-aware fair queuing persist');check(qos.rules[0].set_dscp===46&&qos.rules[0].save_connection_mark,'DSCP and connection-tag classifier persists');check(text().includes('no host queues are changed'),'Lab UI does not imply live traffic shaping');
 click('[data-action="qos-class"][data-id="0:0"]');await until(()=>d.querySelector('#qos-class-form'),'QoS class editor');
 check(one('#qos-class-form [name="burst_bytes"]').min==='1600'&&one('#qos-class-form [name="flows"]').min==='16'&&one('#qos-class-form [name="tx_queue"]').max==='4095','Guided QoS class limits agree with native validation bounds');one('#modal').close();

 nav('granular');click('[data-action="granular-edit"]');fill('#granular-rule-form [name="id"]','restricted-syn');fill('#granular-rule-form [name="name"]','<script>window.injected=true</script>');fill('#granular-rule-form [name="family"]','ipv4');fill('#granular-rule-form [name="source"]','198.51.100.0/24');fill('#granular-rule-form [name="destination_ports"]','445, 3389-3390');fill('#granular-rule-form [name="advanced"]',JSON.stringify({tcp_flags:{mask:['syn','ack'],value:['syn'],negate:false},set_packet_mark:{value:32,mask:255}}));tick('#granular-rule-form [name="enabled"]');tick('#granular-rule-form [name="logging"]');submit('#granular-rule-form');await confirm();
 let rule=(await api('/snapshot')).policy.granular_rules[0];check(rule.enabled&&rule.tcp_flags.value[0]==='syn'&&rule.destination_ports[1].end===3390,'Granular predicate and port ranges persist through the real API');check(rule.logging.rate_per_second===5&&rule.set_packet_mark.mask===255,'Bounded logging and masked mark action persist');check(!d.querySelector('#workspace script')&&w.injected===undefined,'Rule names render as escaped data');
 click('[data-action="granular-edit"][data-id="0"]');fill('#granular-rule-form [name="name"]','Updated restricted SYN');submit('#granular-rule-form');await confirm();rule=(await api('/snapshot')).policy.granular_rules[0];check(rule.tcp_flags.value[0]==='syn'&&rule.set_packet_mark.value===32,'Editing guided fields preserves advanced options');
 nav('utm');await until(()=>text().includes('Not provisioned'),'UTM authority');
 const factValue=label=>[...d.querySelectorAll('#workspace .fact-row')].find(row=>row.querySelector('span')?.textContent===label)?.querySelector('strong')?.textContent;
 check(factValue('Antivirus')==='Disabled'&&factValue('TLS inspection')==='Disabled'&&factValue('Direct web / QUIC')==='Not restricted by proxy policy','Disabled UTM does not display its nested inspection or bypass policies as active');
 click('[data-action="utm-config"]');await until(()=>d.querySelector('#utm-form'),'UTM disabled configuration');
 check(!one('#utm-form [name="automatic_updates"]').checked,'Automatic antivirus signature updates start disabled');
 fill('#utm-form [name="ca_default_validity_days"]',47);fill('#utm-form [name="update_checks_per_day"]',8);submit('#utm-form');await confirm();
 check((await api('/snapshot')).policy.utm.proxy.tls.ca_default_validity_days===47&&!(await api('/snapshot')).policy.utm.antivirus.automatic_updates,'CA generation preference and disabled updater schedule persist without starting protection');
click('[data-action="utm-ca-generate"]');await until(()=>d.querySelector('#utm-ca-generate-form'),'CA generation dialog');check(one('#utm-ca-generate-form [name="validity_days"]').value==='47','CA generation dialog uses the saved next-CA validity preference');fill('#utm-ca-generate-form [name="validity_days"]',30);submit('#utm-ca-generate-form');await until(async()=>Boolean((await api('/utm/ca')).certificate_pem)&&!one('#modal').hasAttribute('open'),'Inspection authority generation');
 let ca=await api('/utm/ca');check(ca.certificate_pem.includes('BEGIN CERTIFICATE')&&!JSON.stringify(ca).includes('PRIVATE KEY'),'Only public inspection certificate is returned');
 click('[data-action="utm-config"]');fill('#utm-form [name="listen_address"]',lan.addresses[0].split('/')[0]);fill('#utm-form [name="allowed_networks"]',initial.management.networks.join('\n'));tick('#utm-form [name="enabled"]');tick('#utm-form [name="redis_enabled"]');tick('#utm-form [name="automatic_updates"]');submit('#utm-form');await confirm();let utm=(await api('/snapshot')).policy.utm;check(utm.enabled&&utm.antivirus.enabled&&utm.redis.enabled,'TLS/AV protection and Redis settings persist');check(one('[data-action="utm-ca-generate"]').disabled,'Active authority cannot be regenerated by an accidental click');
 check(utm.antivirus.automatic_updates&&utm.antivirus.update_checks_per_day===8,'Automatic signature updates require and retain an explicit opt-in and schedule');
 click('[data-action="utm-config"]');await until(()=>d.querySelector('#utm-form'),'UTM HTTP-only configuration');tick('#utm-form [name="tls_enabled"]',false);tick('#utm-form [name="automatic_updates"]',false);submit('#utm-form');await confirm();
 check(factValue('Decrypted proxy content')==='TLS decryption disabled'&&factValue('Automatic signature updates')==='Disabled','HTTP-only antivirus and a disabled updater are labelled accurately');
 check((await api('/snapshot')).policy.utm.antivirus.enabled&&!(await api('/snapshot')).policy.utm.antivirus.automatic_updates,'Automatic signature updates can stop while required download antivirus remains enabled');
 click('[data-action="utm-config"]');await until(()=>d.querySelector('#utm-form'),'Restore TLS configuration');tick('#utm-form [name="tls_enabled"]');submit('#utm-form');await confirm();

 click('[data-action="utm-config"]');tick('#utm-form [name="cache_enabled"]');submit('#utm-form');await until(()=>one('#toast').classList.contains('error'),'Unsafe cache policy rejected');check(!(await api('/snapshot')).policy.utm.cache.enabled,'Cache conflict cannot disable mandatory antivirus');one('#modal').close();
 nav('advanced');click('[data-action="advanced-secret"]');fill('#advanced-secret-form [name="id"]','ui-vpn');fill('#advanced-secret-form [name="value"]','AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=');submit('#advanced-secret-form');await until(()=>!one('#modal').hasAttribute('open'),'VPN secret import');check(!text().includes('AQEBAQE'),'Operational page does not reveal imported secret');
 click('[data-action="advanced-section"][data-id="time"]');fill('#advanced-section-form [name="config"]',JSON.stringify({enabled:true,servers:[{host:'time.cloudflare.com',nts:true}],require_nts:true,serve_networks:[],max_step_seconds:1}));submit('#advanced-section-form');await networkConfirm();check((await api('/snapshot')).policy.advanced.time.require_nts,'Authenticated time policy uses the network transaction');
 const timeSettings=structuredClone((await api('/snapshot')).policy.advanced.time);
 click('[data-action="advanced-toggle"][data-id="time"]');await networkConfirm();
 const disabledTime=(await api('/snapshot')).policy.advanced.time;
 check(!disabledTime.enabled&&JSON.stringify(disabledTime.servers)===JSON.stringify(timeSettings.servers)&&disabledTime.require_nts,'Optional time service can be disabled without discarding NTS configuration');
 click('[data-action="advanced-toggle"][data-id="time"]');await networkConfirm();
 check((await api('/snapshot')).policy.advanced.time.enabled,'Optional time service can be explicitly re-enabled from its retained configuration');

 nav('advanced');click('[data-action="ssh-config"]');check(!one('#ssh-form [name="enabled"]').checked&&!one('#ssh-form [name="password_authentication"]').checked,'SSH and password authentication start disabled');
 const sshKey='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea aegis-public-test-fixture';
 const keyFile=new File([sshKey+'\n'],'operator-public-key.pub',{type:'text/plain'});Object.defineProperty(one('#ssh-form [name="public_key_file"]'),'files',{value:[keyFile],configurable:true});tick('#ssh-form [name="enabled"]');fill('#ssh-form [name="max_auth_tries"]',4);fill('#ssh-form [name="max_sessions"]',6);submit('#ssh-form');await networkConfirm();
 let sshManagement=(await api('/snapshot')).policy.management;check(sshManagement.ssh_enabled&&sshManagement.ssh.authorized_keys[0]===sshKey&&sshManagement.ssh.max_auth_tries===4&&sshManagement.ssh.max_sessions===6,'Public-key file and granular SSH limits persist through supervised service configuration');
 const sshStatus=await api('/ssh');check(typeof sshStatus.service.state==='string'&&sshStatus.service.state!=='running'&&!JSON.stringify(sshStatus).includes('BEGIN OPENSSH PRIVATE KEY'),'Lab SSH status does not claim a native running service or expose private identity');
 nav('advanced');click('[data-action="ssh-config"]');tick('#ssh-form [name="enabled"]',false);submit('#ssh-form');await networkConfirm();sshManagement=(await api('/snapshot')).policy.management;check(!sshManagement.ssh_enabled&&sshManagement.ssh.authorized_keys[0]===sshKey,'Disabling SSH retains reviewed keys and uses connectivity confirmation');
 nav('advanced');click('[data-action="ssh-config"]');fill('#ssh-form [name="authorized_keys"]','command="echo unexpected" '+sshKey);submit('#ssh-form');await until(()=>one('#toast').classList.contains('error'),'SSH key options rejected');check((await api('/snapshot')).policy.management.ssh.authorized_keys[0]===sshKey,'Unauthorized per-key commands cannot alter SSH policy');one('#modal').close();
 nav('providers');await until(()=>text().includes('Connect a local'),'Provider workspace');click('[data-action="add-provider"]');await until(()=>one('#modal').hasAttribute('open')&&d.querySelector('#provider-form'),'Provider modal');
 fill('#provider-form [name="id"]','credential-ui');fill('#provider-form [name="base_url"]','http://127.0.0.1:11434');fill('#provider-form [name="model"]','synthetic-ui-model');fill('#provider-form [name="api_key_env"]','AEGIS_SYNTHETIC_UI_KEY');tick('#provider-form [name="http"]');submit('#provider-form');
 await until(()=>!one('#modal').hasAttribute('open')&&d.querySelector('[data-action="provider-credential"]'),'Provider reference saved');
 check((await api('/providers/credentials')).credentials[0].source==='missing','Provider configuration alone does not fabricate a credential');
 click('[data-action="provider-credential"]');await until(()=>one('#modal').hasAttribute('open')&&d.querySelector('#provider-credential-form'),'Credential modal');fill('#provider-credential-form [name="value"]','disposable-ui-first-value');submit('#provider-credential-form');
 await until(async()=>!one('#modal').hasAttribute('open')&&(await api('/providers/credentials')).credentials[0].source==='stored','Credential stored');
 let credentialStatus=await api('/providers/credentials');check(credentialStatus.credential_revision===1&&credentialStatus.credentials[0].present,'Write-only credential submission persists revision and presence');
 check(!d.body.textContent.includes('disposable-ui-first-value')&&!one('#modal-body').querySelector('input[name="value"]')?.value,'Credential is cleared from the modal and absent from rendered status');
 let providerSnapshot=await api('/snapshot'),sharedProvider=structuredClone(providerSnapshot.providers[0]);sharedProvider.id='credential-ui-shared';await api('/providers','PUT',{expected_generation:providerSnapshot.generation,providers:[...providerSnapshot.providers,sharedProvider]});click('#refresh');await until(()=>text().includes('Shared by credential-ui, credential-ui-shared'),'Shared credential reference');
 check((await api('/providers/credentials')).credentials[0].provider_ids.length===2,'Shared reference identifies every affected provider in metadata and UI');
 click('[data-action="provider-credential"]');await until(()=>one('#modal').hasAttribute('open')&&d.querySelector('#provider-credential-form'),'Rotate credential modal');fill('#provider-credential-form [name="value"]','disposable-ui-rotated-value');submit('#provider-credential-form');
 await until(async()=>!one('#modal').hasAttribute('open')&&(await api('/providers/credentials')).credential_revision===2,'Credential rotation');
 check((await api('/snapshot')).generation===providerSnapshot.generation+1,'Secret-only rotation preserves configuration generation');
 click('[data-action="provider-credential-remove"]');await until(()=>one('#modal').hasAttribute('open')&&d.querySelector('#provider-credential-form'),'Remove credential modal');check(one('#provider-credential-form').textContent.includes('blocks startup-environment fallback'),'Removal explains persistent inherited-key suppression');submit('#provider-credential-form');
 await until(async()=>!one('#modal').hasAttribute('open')&&(await api('/providers/credentials')).credentials[0].source==='removed'&&text().includes('removed'),'Credential removal');credentialStatus=await api('/providers/credentials');
 check(credentialStatus.credential_revision===3&&!credentialStatus.credentials[0].present&&text().includes('removed'),'Removed reference has explicit metadata and a visible status badge');
 check(!JSON.stringify(await api('/snapshot')).includes('disposable-ui-')&&!JSON.stringify(await api('/audit')).includes('disposable-ui-')&&!JSON.stringify(credentialStatus).includes('disposable-ui-'),'Snapshot, audit and status never expose submitted credential values');
 click('[data-action="provider-credential"]');await until(()=>one('#modal').hasAttribute('open')&&d.querySelector('#provider-credential-form'),'Concurrent credential modal');fill('#provider-credential-form [name="value"]','disposable-ui-stale-value');
 await api('/providers/credentials','PUT',{reference:'AEGIS_SYNTHETIC_UI_KEY',value:'disposable-ui-current-value',expected_generation:credentialStatus.generation,expected_credential_revision:credentialStatus.credential_revision});submit('#provider-credential-form');await until(()=>one('#toast').textContent.includes('credential revision conflict'),'Stale credential edit rejected');
 check((await api('/providers/credentials')).credential_revision===4&&one('#provider-credential-form [name="value"]').value==='','Conflicting edit cannot overwrite a newer value and clears the entered password');one('#modal').close();
 nav('learning');check(text().includes('pattern')&&text().includes('feedback'),'Learning page exposes persistent pattern feedback');
 check(errors.length===0,'No JavaScript runtime errors');
 fs.writeFileSync(path.join(out,'results.json'),JSON.stringify({binary_sha256:require('node:crypto').createHash('sha256').update(fs.readFileSync(binary)).digest('hex'),checks,errors,scope:'Actual local controller HTTP API and shipped JavaScript; lab enforcement; separately labeled injected native-status rendering checks',limitations:['No rendered pixels or responsive geometry','No actual browser CSP execution','Native dialog methods shimmed','Injected native observations verify rendering only','Native network enforcement tested separately']},null,2));console.log(JSON.stringify({passed:checks.length,report:path.join(out,'results.json')}));
})().catch(error=>{console.error(error.stack);if(dom)fs.writeFileSync(path.join(out,'failure.txt'),dom.window.document.body.textContent);fs.writeFileSync(path.join(out,'failure-results.json'),JSON.stringify({checks,errors},null,2));process.exitCode=1;}).finally(()=>{if(dom)dom.window.close();if(service)service.kill('SIGTERM');setTimeout(()=>process.exit(process.exitCode||0),100);});
