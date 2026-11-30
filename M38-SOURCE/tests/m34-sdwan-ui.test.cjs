'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const vm=require('node:vm');
const fs=require('node:fs');
const path=require('node:path');
const src=fs.readFileSync(path.join(__dirname,'../web/sdwan-ui.js'),'utf8');
function fixture(){
 const state={network:{config:{revision:1,interfaces:[
 {id:'l',name:'lan0',role:'lan',enabled:true,ipv4_mode:'static',addresses:['10.7.0.1/24','fd30:7::1/64']},
 {id:'x',name:'wan0',role:'wan',enabled:true,ipv4_mode:'static',addresses:['192.0.2.2/24','2001:db8:1::2/64']},
 {id:'y',name:'wan1',role:'wan',enabled:true,ipv4_mode:'static',addresses:['198.51.100.2/24','2001:db8:2::2/64']}
 ],management:{interfaces:['l']},sdwan:{enabled:false,lan:[],uplinks:[]}}},status:{sdwan:{active:false}},snapshot:{policy:{advanced:{wireguard:[{name:'wg-anchor',enabled:true,addresses:['10.250.0.2/30','fd30:250::2/64']}]}}}};
 const saved=[],dialogs=[];const win={};vm.runInNewContext(src,{window:win,structuredClone});
 const api=win.AegisSdwanUi.create({state,heading:(a,b,c)=>a+b+(c||''),badge:x=>x,table:(h,r)=>r.join(''),fact:(a,b)=>a+':'+b,
 esc:x=>String(x).replaceAll('&','&amp;').replaceAll('<','&lt;'),modal:(a,b)=>dialogs.push(b),saveNetwork:async c=>saved.push(c)});
 const entries=new Map([['enabled','on'],['ipv6_enabled','on'],['lan',['lan0']],['wireguard_overlays',['wg-anchor']]]);
 for(const [wan,v4,gw,v6,gw6,index] of [['wan0','192.0.2.2/24','192.0.2.1','2001:db8:1::2/64','fe80::1',0],['wan1','198.51.100.2/24','198.51.100.1','2001:db8:2::2/64','fe80::1',1]]){
  for(const [key,val] of Object.entries({enabled:'on',source:v4,gateway:gw,source6:v6,gateway6:gw6,
    table:String(2100+index),weight:'5',probes:'1.1.1.1:443,9.9.9.9:443',probes6:'[2606:4700:4700::1111]:443,[2620:fe::fe]:443'})) entries.set(`wan:${wan}:${key}`,val);
 }
 const fd={get:key=>entries.get(key)||null,has:key=>entries.has(key),getAll:key=>entries.get(key)||[]};
 return {api,state,saved,dialogs,entries,fd};
}
test('dual-stack WAN source and independent IPv6 probes serialized by guarded network API',async()=>{
 const f=fixture();await f.api.submit(null,f.fd);
 assert.equal(f.saved[0].sdwan.ipv6_enabled,true);
 assert.equal(f.saved[0].sdwan.uplinks[0].ipv6.gateway6,'fe80::1');
 assert.equal(f.saved[0].sdwan.uplinks[1].ipv6.probes6[1].port,443);
 assert.equal(f.saved[0].sdwan.egress_anchor,undefined);
});
test('anchor public continuity mode is dedicated and explicit',async()=>{
 const f=fixture();for(const [key,value] of Object.entries({tunnel:'wg-anchor',source4:'10.250.0.2/30',source6:'fd30:250::2/64',peer4:'10.250.0.1',peer6:'fd30:250::1',probe_port:'15443'}))f.entries.set('anchor:'+key,value);
 await f.api.submit(null,f.fd);const a=f.saved[0].sdwan.egress_anchor;
 assert.equal(a.tunnel,'wg-anchor');assert.equal(a.probe_port,15443);
 assert.equal(a.peer6,'fd30:250::1');
});
test('anchor cannot be enabled without IPv6 and managed overlay',async()=>{
 const f=fixture();f.entries.set('anchor:tunnel','wg-unknown');
 await assert.rejects(f.api.submit(null,f.fd),/managed WireGuard/);
 f.entries.set('anchor:tunnel','wg-anchor');f.entries.delete('ipv6_enabled');
 await assert.rejects(f.api.submit(null,f.fd),/dual-stack/);
});
test('IPv6 is all-or-nothing per WAN, untrusted probe input rejected',async()=>{
 const f=fixture();f.entries.delete('wan:wan0:gateway6');
 await assert.rejects(f.api.submit(null,f.fd),/IPv6/);
 f.entries.set('wan:wan0:gateway6','fe80::1');f.entries.set('wan:wan0:probes6','example.com:443,[2620:fe::fe]:443');
 await assert.rejects(f.api.submit(null,f.fd),/IPv6 probes/);
});
test('all M34 form labels render safely',()=>{
 const f=fixture();f.api.dialog();assert.match(f.dialogs[0],/Stable public egress/);
 assert.match(f.dialogs[0],/name="ipv6_enabled"/);
 assert.match(f.dialogs[0],/name="anchor:tunnel"/);
 assert.match(f.dialogs[0],/Gateway IPv6/);
});
