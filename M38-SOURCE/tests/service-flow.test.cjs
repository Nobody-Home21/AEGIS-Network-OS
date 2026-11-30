'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');
const file=path.join(__dirname,'../web/service-flow.js');
const ctx={window:{}};
vm.runInNewContext(fs.readFileSync(file,'utf8'),ctx,{filename:file});
const api=ctx.window.AegisServiceFlow;
assert.ok(api?.build && api?.render);
let passes=0;
const test=(name,fn)=>{try{fn();passes++;console.log('PASS',name)}catch(e){console.error('FAIL',name,e);process.exitCode=1;}};
const baseline=()=>({
  snapshot:{policy:{revision:7,hostname:'aegis',nat:[{enabled:false}],rules:[{enabled:true}],
    dns:{enabled:true,client_enabled:true},ips:{enabled:false},geo:{enabled:false},qos:{enabled:false},utm:{enabled:false,antivirus:{enabled:false,automatic_updates:false},redis:{enabled:false}},
    management:{ssh_enabled:false},advanced:{wireguard:[],tunnels:[],vrfs:[],time:{enabled:false},routing:{enabled:false},ha:{enabled:false},logging:{enabled:false}}},
    providers:[],proposals:[],active_actions:[],evidence:[]},
  status:{live_enforcement:true},
  services:{dns_service:{enabled:true,state:'running'},system_dns:{enabled:true,state:'running',mode:'shared'},
    dhcpv4:{enabled:true,state:'running'},dhcpv6:{enabled:false,state:'disabled'},router_advertisements:{enabled:false,state:'disabled'},
    dhcpv4_relay:{enabled:false,state:'disabled'},dhcpv6_relay:{enabled:false,state:'disabled'},dnsmasq:{role:'dns_dhcpv4'}},
  extensions:{data:{utm:{services:[]},advanced:{services:[],interfaces:[]}}},
  network:{config:{interfaces:[{name:'eth0',enabled:true},{name:'eth1',enabled:false}]}},
  dashboard:{sampled_at:100,connections:{count:42},interfaces:[{name:'eth0',rx_bps:1000,tx_bps:2000,carrier:true},{name:'eth1',rx_bps:700,tx_bps:700,carrier:true}]},
  observation:{sensor:{status:'running'}}
});
const get=x=>api.build(x.snapshot,x.status,x.services,x.extensions,x.network,x.dashboard,x.observation);
const has=(g,id)=>g.nodes.some(n=>n.id===id);
const edge=(g,a,b)=>g.edges.find(e=>e.from===a&&e.to===b);
test('minimal graph includes only core and explicitly enabled family services',()=>{const g=get(baseline());for(const id of ['management','firewall','dns','system_dns','dhcpv4'])assert.ok(has(g,id),id);for(const id of ['nat','dhcpv6','router_advertisements','dhcpv4_relay','dhcpv6_relay','inspection','geo','qos','ai','squid','icap','clamd','redis','freshclam'])assert.ok(!has(g,id),id)});
test('disabled DHCPv6 does not inherit DHCPv4 enable',()=>{const x=baseline();x.services.dhcpv6={enabled:false,state:'running'};assert.ok(!has(get(x),'dhcpv6'))});
test('enable DHCPv6 adds node independently and preserves DHCPv4',()=>{const x=baseline();x.services.dhcpv6={enabled:true,state:'running'};const g=get(x);assert.ok(has(g,'dhcpv6'));assert.ok(has(g,'dhcpv4'));});
test('disabling DHCPv4 removes node without removing DNS',()=>{const x=baseline();x.services.dhcpv4.enabled=false;const g=get(x);assert.ok(!has(g,'dhcpv4'));assert.ok(has(g,'dns'));assert.ok(!edge(g,'dns','dhcpv4'))});
test('turning off a service removes its old edges immediately',()=>{const x=baseline();assert.ok(edge(get(x),'dns','system_dns'));x.services.system_dns.enabled=false;assert.ok(!has(get(x),'system_dns'));assert.ok(!edge(get(x),'dns','system_dns'))});
test('stopped enabled service stays visible as fault and interconnection becomes inactive',()=>{const x=baseline();x.services.dns_service.state='stopped';const g=get(x);assert.equal(g.nodes.find(n=>n.id==='dns').health,'fault');assert.equal(edge(g,'dns','system_dns').active,false)});
test('unexpected listener on a disabled service is never displayed as enabled',()=>{const x=baseline();x.services.dhcpv6.unexpected_listener=true;assert.equal(has(get(x),'dhcpv6'),false)});
test('DHCPv6 and router advertisements are distinct enabled switches',()=>{const x=baseline();x.services.router_advertisements={enabled:true,state:'running'};let g=get(x);assert.ok(!has(g,'dhcpv6'));assert.ok(has(g,'router_advertisements'));assert.ok(!edge(g,'dhcpv6','router_advertisements'));x.services.dhcpv6={enabled:true,state:'running'};g=get(x);assert.ok(edge(g,'dhcpv6','router_advertisements'));x.services.router_advertisements.enabled=false;assert.ok(!edge(get(x),'dhcpv6','router_advertisements'));});
test('newly enabled UTM subservices appear and connect only under their real switches',()=>{const x=baseline();x.snapshot.policy.utm.enabled=true;x.snapshot.policy.utm.antivirus.enabled=true;x.snapshot.policy.utm.redis.enabled=true;x.extensions.data.utm.services=['squid','icap','clamd','redis'].map(service=>({service,owned_running:true}));const g=get(x);for(const name of ['squid','icap','clamd','redis'])assert.equal(g.nodes.find(n=>n.id===name).health,'running');assert.equal(edge(g,'squid','icap').active,true);assert.equal(edge(g,'icap','clamd').active,true);assert.equal(edge(g,'icap','redis').active,true);assert.equal(has(g,'freshclam'),false);});
test('removing AV config removes ICAP ClamAV and Redis relation without hiding Squid',()=>{const x=baseline();x.snapshot.policy.utm.enabled=true;x.snapshot.policy.utm.antivirus.enabled=true;x.snapshot.policy.utm.antivirus.enabled=false;x.snapshot.policy.utm.redis.enabled=true;const g=get(x);assert.ok(has(g,'squid'));assert.ok(has(g,'redis'));assert.ok(!has(g,'icap'));assert.ok(!has(g,'clamd'));assert.equal(edge(g,'icap','redis'),undefined);});
test('proxy stopped state is fault even if enabled',()=>{const x=baseline();x.snapshot.policy.utm.enabled=true;x.extensions.data.utm.services=[{service:'squid',owned_running:false}];const g=get(x);assert.equal(g.nodes.find(n=>n.id==='squid').health,'fault');});
test('enabled Geo and QoS link to policy, disabled switches do not',()=>{const x=baseline();x.snapshot.policy.geo.enabled=true;x.snapshot.policy.qos.enabled=true;let g=get(x);assert.ok(edge(g,'geo','firewall'));assert.ok(edge(g,'qos','firewall'));x.snapshot.policy.qos.enabled=false;g=get(x);assert.ok(!has(g,'qos'));assert.ok(!edge(g,'qos','firewall'))});
test('IDS / IPS remains one actual Suricata sensor and does not imply decrypted flows',()=>{const x=baseline();x.snapshot.policy.ips.enabled=true;const g=get(x);assert.ok(has(g,'inspection'));assert.ok(edge(g,'firewall','inspection'));assert.ok(!has(g,'ips'));assert.ok(!has(g,'ids'))});
test('configured provider has no manufactured AI enforcement link',()=>{const x=baseline();x.snapshot.providers=[{id:'provider1'}];const g=get(x);assert.equal(g.nodes.find(n=>n.id==='ai').health,'unverified');assert.ok(!edge(g,'ai','firewall'));});
test('AI link only after recorded activated provider proposal and exact active action',()=>{const x=baseline();x.snapshot.providers=[{id:'provider1'}];x.snapshot.proposals=[{status:'proposed',provider_id:'provider1',proposal:{id:'a',action:'drop',target:'1.2.3.4'}}];assert.ok(!edge(get(x),'ai','firewall'));x.snapshot.proposals[0].status='active';assert.ok(!edge(get(x),'ai','firewall'));x.snapshot.active_actions=[{proposal:{id:'a'}}];assert.ok(edge(get(x),'ai','firewall'));x.snapshot.active_actions=[];assert.ok(!edge(get(x),'ai','firewall'));});
test('newly enabled advanced service comes from backend compiled plan only',()=>{const x=baseline();x.extensions.data.advanced.services=[{id:'chrony',state:'running',installed:true}];assert.ok(has(get(x),'advanced:chrony'));x.extensions.data.advanced.services=[];assert.ok(!has(get(x),'advanced:chrony'));});
test('disabled virtual interface is absent despite observed device',()=>{const x=baseline();x.snapshot.policy.advanced.wireguard=[{name:'wg0',enabled:false}];x.extensions.data.advanced.interfaces=[{name:'wg0',present:true,owned:true}];assert.ok(!get(x).nodes.some(n=>n.kind==='interface'));x.snapshot.policy.advanced.wireguard[0].enabled=true;assert.ok(get(x).nodes.some(n=>n.kind==='interface'&&n.health==='running'));});
test('extensions failure is flagged and not replaced with synthetic success',()=>{const x=baseline();x.snapshot.policy.utm.enabled=true;x.extensions={error:'Timed out'};const g=get(x);assert.equal(g.nodes.find(n=>n.id==='squid').health,'unverified');assert.ok(g.extUnavailable.includes('Timed out'));});
test('lab mode is visible and does not imply enforcement',()=>{const x=baseline();x.status.live_enforcement=false;const g=get(x);assert.equal(g.nodes.find(n=>n.id==='firewall').health,'lab');assert.match(api.render(g),/no packet enforcement/i);});
test('interface traffic retains only actual enabled interface samples',()=>{const g=get(baseline());assert.equal(g.interfaces.length,1);assert.equal(g.interfaces[0].rx_bps,1000);assert.equal(g.interfaces[0].name,'eth0');});
test('unknown bytes/packet rates are printed Unavailable not zero',()=>{const x=baseline();x.dashboard.interfaces[0].rx_bps=null;const g=get(x);assert.equal(g.interfaces[0].rx_bps,null);assert.match(api.render(g),/Unavailable/)});
test('no model or missing source produces a truthful unavailable panel',()=>{assert.equal(api.build(null,null,null).available,false);assert.match(api.render(api.build(null,null,null)),/unavailable/i)});
test('injected source data is escaped in SVG, labels, and event feed',()=>{const x=baseline();x.services.dns_service.detail='<img src=x onerror=alert(1)>';x.snapshot.evidence=[{id:'1',kind:'<svg>',summary:'<script>alert(1)</script>',source:'evil',timestamp:1}];const result=api.render(get(x),'dns');assert.ok(!result.includes('<img src=x'));assert.ok(!result.includes('<script>alert'));assert.ok(result.includes('&lt;script&gt;'));});
test('all rendered graph edges reference an actual enabled node',()=>{const x=baseline();x.snapshot.policy.ips.enabled=true;x.snapshot.policy.geo.enabled=true;x.snapshot.policy.utm.enabled=true;x.snapshot.policy.utm.antivirus.enabled=true;x.snapshot.providers=[{id:'model'}];const g=get(x);const ids=new Set(g.nodes.map(n=>n.id));for(const e of g.edges)assert.ok(ids.has(e.from)&&ids.has(e.to),e.id);});
test('no startup data is treated as an enabled optional service',()=>{const x=baseline();x.snapshot.policy.advanced.wireguard=[];x.extensions={data:{}};const g=get(x);assert.equal(g.nodes.filter(n=>n.id.startsWith('advanced:')).length,0);});
test('graph is deterministic for identical authoritative snapshots',()=>{const x=baseline();assert.equal(api.render(get(x)),api.render(get(x)));});
console.log(`Service-flow model: ${passes} passed, ${26-passes} failed`);
if(passes!==26)process.exitCode=1;
