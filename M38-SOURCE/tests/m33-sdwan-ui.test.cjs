'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const vm=require('node:vm');
const fs=require('node:fs');
const path=require('node:path');
const source=fs.readFileSync(path.join(__dirname,'../web/sdwan-ui.js'),'utf8');
function fixture(){
  const net={revision:9,schema_version:1,interfaces:[
    {id:'a',name:'lan0',role:'lan',enabled:true,ipv4_mode:'static',addresses:['10.7.0.1/24']},
    {id:'b',name:'wan0',role:'wan',enabled:true,ipv4_mode:'static',addresses:['192.0.2.2/24']},
    {id:'c',name:'wan1',role:'wan',enabled:true,ipv4_mode:'static',addresses:['198.51.100.2/24']},
    {id:'d',name:'wan2',role:'wan',enabled:true,ipv4_mode:'dhcp',addresses:[]},
    {id:'e',name:'wan3',role:'wan',enabled:true,ipv4_mode:'static',addresses:['203.0.113.2/24']},
  ], management:{interfaces:['a','e'],allow_wan:true},sdwan:{enabled:false,lan:[],uplinks:[]}};
  const state={network:{config:net},status:{sdwan:{active:false}}};
  const saved=[],dialogs=[];
  const win={};
  vm.runInNewContext(source,{window:win,structuredClone}, {timeout:500});
  const api=win.AegisSdwanUi.create({state,structuredClone,heading:(a,b,c='')=>`<h1>${a}</h1>${b}${c}`,
    table:(_headers,items)=>`TABLE:${items.join('')}`,
    badge:(a)=>a,fact:(a,b)=>`${a}:${b};`,esc:x=>String(x).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;'),modal:(a,b)=>dialogs.push([a,b]),
    saveNetwork:async c=>saved.push(c)});
  const values=new Map();
  values.set('enabled','on');values.set('lan',['lan0']);
  for(const [name,source,gateway,table] of [['wan0','192.0.2.2/24','192.0.2.1',2100],['wan1','198.51.100.2/24','198.51.100.1',2101]]){
    values.set(`wan:${name}:enabled`,'on');values.set(`wan:${name}:source`,source);
    values.set(`wan:${name}:gateway`,gateway);values.set(`wan:${name}:table`,String(table));
    values.set(`wan:${name}:weight`,'10');values.set(`wan:${name}:probes`,'1.1.1.1:443, 9.9.9.9:443');
  }
  const fd={get:name=>values.get(name)||null, has:name=>values.has(name),getAll:name=>values.get(name)||[]};
  return {api,state,net,saved,dialogs,values,fd};
}

test('web SD-WAN status distinguishes configured intent and runtime evidence',()=>{
  const f=fixture();assert.match(f.api.page(),/Not active/);
  f.state.status.sdwan={active:true,healthy:1,uplinks:2,states:[{device:'wan0',up:true,good:3,bad:0}]};
  f.state.network.config.sdwan={enabled:true,lan:['lan0'],uplinks:[{name:'wan0',device:'wan0',source4:'192.0.2.2/24',gateway4:'192.0.2.1',table:2100,weight:10,probes4:[]}]} ;
  assert.match(f.api.page(),/Kernel data plane/);assert.match(f.api.page(),/Healthy/);
});
test('editor only exposes dedicated, static, non-management WANs',()=>{
  const f=fixture();f.api.dialog();const html=f.dialogs[0][1];
  assert.match(html,/wan0/);assert.match(html,/wan1/);
  assert.doesNotMatch(html,/name="wan:wan2:enabled"/);
  assert.doesNotMatch(html,/name="wan:wan3:enabled"/);
  assert.match(html,/two/i);
});
test('two WANs and one LAN stage a single guarded native network transaction',async()=>{
  const f=fixture();await f.api.submit(null,f.fd);
  assert.equal(f.saved.length,1);assert.equal(f.saved[0].sdwan.enabled,true);
  assert.equal(f.saved[0].sdwan.uplinks.length,2);
  assert.equal(f.saved[0].sdwan.uplinks[0].device,'wan0');
  assert.equal(f.saved[0].sdwan.uplinks[1].table,2101);
  assert.equal(f.saved[0].sdwan.uplinks[1].probes4[1].port,443);
  assert.equal(f.net.sdwan.enabled,false,'original input must remain unchanged');
});
test('disable sends empty config instead of retaining active endpoints',async()=>{
  const f=fixture();f.values.delete('enabled');await f.api.submit(null,f.fd);
  assert.equal(f.saved[0].sdwan.enabled,false);assert.deepEqual(JSON.parse(JSON.stringify(f.saved[0].sdwan.uplinks)),[]);
});
test('invalid and duplicate probe addresses cannot be staged',async()=>{
  const f=fixture();for(const value of ['192.0.2.9:0,9.9.9.9:443','example.com:443,9.9.9.9:443','1.1.1.1:443','1.1.1.1:443, 1.1.1.1:443']){
    f.values.set('wan:wan0:probes',value);
    await assert.rejects(f.api.submit(null,f.fd),/probe/i);
  }assert.equal(f.saved.length,0);
});
test('single WAN rejected, and weight above bounded selection budget refused',async()=>{
  const f=fixture();f.values.delete('wan:wan1:enabled');
  await assert.rejects(f.api.submit(null,f.fd),/2–8/);
  f.values.set('wan:wan1:enabled','on');f.values.set('wan:wan0:weight','300');
  await assert.rejects(f.api.submit(null,f.fd),/invalid IPv4/);
  assert.equal(f.saved.length,0);
});
test('duplicate table ownership rejected',async()=>{
  const f=fixture();f.values.set('wan:wan1:table','2100');
  await assert.rejects(f.api.submit(null,f.fd),/distinct/);
});
test('existing WAN mark identity cannot silently reorder or lose a circuit',async()=>{
  const f=fixture();f.net.sdwan={enabled:true,lan:['lan0'],uplinks:[{name:'wan0',device:'wan0',table:2100,weight:1}]};
  f.net.management.interfaces=['a'];
  for(const [key,value] of Object.entries({enabled:'on',source:'203.0.113.2/24',gateway:'203.0.113.1',table:'2102',weight:'1',probes:'1.1.1.1:443, 9.9.9.9:443'}))f.values.set(`wan:wan3:${key}`,value);
  f.values.delete('wan:wan0:enabled');
  await assert.rejects(f.api.submit(null,f.fd),/cold boot/);
});
test('form output does not interpret device strings as markup',()=>{
  const f=fixture();f.net.interfaces[1].name='wan<svg onload=alert(1)>';
  f.api.dialog();assert.doesNotMatch(f.dialogs[0][1],/<svg/);
  assert.match(f.dialogs[0][1],/&lt;svg/);
});
