'use strict';
// Unit-exercise actual bondDialog/saveBond console handlers without an HTTP server.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const vm=require('node:vm');
const fs=require('node:fs');
const path=require('node:path');
const app=fs.readFileSync(path.join(__dirname,'../web/app.js'),'utf8');
const begin=app.indexOf('  function bondDialog(id) {');
const end=app.indexOf('  function linkDialog(kind,id)',begin);
assert.ok(begin>=0&&end>begin, 'M32 bonding UI needs a stable compiled controller');
const source=app.slice(begin,end);

function fixture(){
  const ports=[0,1,2,3].map(n=>({id:`52:54:00:44:55:0${n+1}`,mac:`52:54:00:44:55:0${n+1}`,
    kind:'ethernet',name:`nic${n}`,role:n===0?'wan':'lan',enabled:true,mtu:1500,
    ipv4_mode:n===1?'static':'disabled',addresses:n===1?['10.0.5.1/24']:[],
    fallback_address:null,dhcp_server:false}));
  const config={revision:4,schema_version:1,interfaces:ports,
    management:{interfaces:[ports[1].id],allow_wan:false,allowed_networks:['0.0.0.0/0'],https_port:8443},
    routes:[{id:'r1',enabled:true,destination:'198.18.0.0/16',interface_id:ports[1].id,gateway:null,metric:10}]};
  const state={network:{config}};
  const saved=[];const dialogs=[];
  const env={state,structuredClone,Date,Set,Number,Error,
    esc:v=>String(v??'').replaceAll('<','&lt;'),
    inputField:(name)=>`<input name="${name}">`,
    checkField:(name)=>`<input name="${name}" type="checkbox">`,
    selectField:(name,label,values)=>`<select name="${name}">${values.map(v=>Array.isArray(v)?`<option value="${v[0]}">${v[1]}</option>`:`<option>${v}</option>`).join('')}</select>`,
    modal:(title,body)=>dialogs.push({title,body}),
    saveNetwork:async c=>saved.push(c)};
  const funcs=vm.runInNewContext(source+';({bondDialog,saveBond})',env,{timeout:250});
  const memberIds=[ports[1].id,ports[2].id];
  function form(values={}){return {dataset:{id:values.id||''}};}
  function selection(members=memberIds,{transfer='',reparent=false}={}){
    return {getAll:key=>key==='members'?members:[],has:key=>key==='reparent_vlans'&&reparent};
  }
  const values={name:'bond0',label:'Aggregation',role:'lan',mtu:'1500',mode:'802.3ad',
    miimon_ms:'100',updelay_ms:'200',downdelay_ms:'200',lacp_rate:'fast',
    xmit_hash_policy:'layer3+4',transfer:ports[1].id};
  return {ports,state,config,memberIds,values,form,selection,dialogs,saved,...funcs};
}

test('bonding UI exposes seven kernel modes and member/transfer controls',()=>{
  const f=fixture();f.bondDialog('');
  assert.match(f.dialogs[0].body,/802\.3ad/);
  assert.match(f.dialogs[0].body,/balance-rr/);
  assert.match(f.dialogs[0].body,/active-backup/);
  assert.match(f.dialogs[0].body,/balance-tlb/);
  assert.match(f.dialogs[0].body,/balance-alb/);
  assert.match(f.dialogs[0].body,/balance-xor/);
  assert.match(f.dialogs[0].body,/broadcast/);
  assert.match(f.dialogs[0].body,/miimon_ms/);
  assert.match(f.dialogs[0].body,/transfer/);
});

test('bond wizard migrates addressing, route, and management atomically in config transaction',async()=>{
  const f=fixture();await f.saveBond(f.form(),f.values,f.selection());
  assert.equal(f.saved.length,1);
  const next=f.saved[0],bond=next.interfaces.find(i=>i.kind==='bond');
  assert.equal(bond.name,'bond0');assert.equal(bond.bond.mode,'802.3ad');
  assert.equal(bond.bond.lacp_rate,'fast');assert.equal(bond.bond.xmit_hash_policy,'layer3+4');
  assert.deepEqual(Array.from(bond.addresses),['10.0.5.1/24']);
  assert.equal(next.management.interfaces[0],bond.id);
  assert.equal(next.routes[0].interface_id,bond.id);
  assert.equal(next.interfaces[1].ipv4_mode,'disabled');
  assert.equal(next.interfaces[1].addresses.length,0);
  assert.equal(f.config.interfaces.length,4,'original revision must not mutate');
});

test('bond wizard rejects unaddressed port omissions and mixed WAN/LAN',async()=>{
  const f=fixture();
  const noTransfer={...f.values,transfer:''};
  await assert.rejects(f.saveBond(f.form(),noTransfer,f.selection()),/has layer-3 settings/);
  await assert.rejects(f.saveBond(f.form(),f.values,f.selection([f.ports[0].id,f.ports[1].id])),/same zone/);
  assert.equal(f.saved.length,0);
});

test('bond wizard rejects duplicate members, unsupported topology, and invalid link polling',async()=>{
  const f=fixture();
  await assert.rejects(f.saveBond(f.form(),f.values,f.selection([f.ports[1].id])),/2 to 8/);
  await assert.rejects(f.saveBond(f.form(),f.values,f.selection([f.ports[1].id,f.ports[1].id])),/distinct/);
  await assert.rejects(f.saveBond(f.form(),{...f.values,updelay_ms:'225'},f.selection()),/multiples/);
  f.config.interfaces.push({id:'bridge-office',kind:'bridge',members:[f.ports[2].id]});
  await assert.rejects(f.saveBond(f.form(),f.values,f.selection()),/already owned/);
});

test('non-LACP modes normalize options the kernel rejects outside their context',async()=>{
  const f=fixture();await f.saveBond(f.form(),{...f.values,mode:'active-backup'},f.selection());
  const bond=f.saved[0].interfaces.at(-1).bond;
  assert.equal(bond.lacp_rate,'slow');assert.equal(bond.xmit_hash_policy,'layer2+3');
});

test('editing a running bond preserves its existing addresses and management intent',async()=>{
  const f=fixture();await f.saveBond(f.form(),f.values,f.selection());
  const initial=f.saved[0];const bond=initial.interfaces.find(i=>i.kind==='bond');
  const second=fixture();second.state.network.config=initial;
  await second.saveBond(second.form({id:bond.id}),{...f.values,mode:'active-backup',transfer:''},second.selection());
  const modified=second.saved[0].interfaces.find(i=>i.id===bond.id);
  assert.equal(modified.bond.mode,'active-backup');
  assert.deepEqual(Array.from(modified.addresses),['10.0.5.1/24']);
  assert.equal(second.saved[0].management.interfaces[0],bond.id);
});

test('address migration prevents accidental VLAN orphaning',async()=>{
  const f=fixture();f.config.interfaces.push({id:'vlan-office',kind:'vlan',parent:f.ports[1].id,vlan_id:20});
  await assert.rejects(f.saveBond(f.form(),f.values,f.selection()),/must be reparented/);
  await f.saveBond(f.form(),f.values,f.selection(f.memberIds,{reparent:true}));
  assert.equal(f.saved[0].interfaces.find(i=>i.id==='vlan-office').parent,f.saved[0].interfaces.find(i=>i.kind==='bond').id);
});
