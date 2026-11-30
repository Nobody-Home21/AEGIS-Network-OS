'use strict';
// Inert controls for the actual proposed fixture functions. No controller or network.
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const here=__dirname,source=fs.readFileSync(path.join(here,'proposed-core-m05-dom.cjs'),'utf8'),before=fs.readFileSync(path.join(here,'before-core-m05-dom.cjs'),'utf8');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex'),records=[];
function pass(name){records.push({name,result:'PASS'});}
const start=source.indexOf('function observeAdvancedUiWrite('),end=source.indexOf('async function until(',start);
assert(start>0&&end>start);
const observerSource=source.slice(start,end);
function observer(){const context={advancedUiWrites:[],URL};vm.createContext(context);vm.runInContext(observerSource,context);return context;}
function options(config){return {method:'PUT',headers:{Authorization:'synthetic-unused-marker'},body:JSON.stringify({expected_revision:1,config})};}
const target=new URL('http://127.0.0.1/api/advanced');

(async()=>{
  {
    const c=observer(),o=options({dhcpv6_enabled:false,router_advertisements_enabled:false});
    c.observeAdvancedUiWrite(target,o);assert(c.explicitDisabledAdvancedUiWrite());
    assert.deepEqual(JSON.parse(JSON.stringify(c.advancedUiWrites)),[{dhcpv6_present:true,dhcpv6_false:true,ra_present:true,ra_false:true}]);
    pass('Only explicit false values with both own properties satisfy the outgoing-request criterion');
  }
  {
    for(const config of [{},{dhcpv6_enabled:false},{router_advertisements_enabled:false},{dhcpv6_enabled:true,router_advertisements_enabled:false},{dhcpv6_enabled:false,router_advertisements_enabled:null}]){
      const c=observer();c.observeAdvancedUiWrite(target,options(config));assert.equal(c.explicitDisabledAdvancedUiWrite(),false);
    }
    pass('Missing, true and null switches fail even if a backend later retains disabled values');
  }
  {
    const c=observer(),o=options({dhcpv6_enabled:false,router_advertisements_enabled:false});
    c.observeAdvancedUiWrite(target,o);c.observeAdvancedUiWrite(target,o);assert.equal(c.explicitDisabledAdvancedUiWrite(),false);
    pass('Two UI mutations fail the exactly-one-request criterion');
  }
  {
    const c=observer();c.observeAdvancedUiWrite(target,{method:'PUT',body:'{synthetic-opaque-secret'});
    assert.equal(c.explicitDisabledAdvancedUiWrite(),false);assert(!JSON.stringify(c.advancedUiWrites).includes('synthetic'));
    pass('Malformed bodies fail without storing body contents');
  }
  {
    const c=observer(),o=options({dhcpv6_enabled:false,router_advertisements_enabled:false,private_key:'synthetic-private-key-value'}),copy=JSON.stringify(o);
    Object.freeze(o.headers);Object.freeze(o);c.observeAdvancedUiWrite(target,o);
    assert.equal(JSON.stringify(o),copy);assert(!JSON.stringify(c.advancedUiWrites).includes('synthetic'));
    assert(Object.values(c.advancedUiWrites[0]).every(v=>typeof v==='boolean'));
    pass('Observation retains booleans only and leaves supplied body and headers unchanged');
  }
  {
    const c=observer();c.observeAdvancedUiWrite(new URL('http://127.0.0.1/api/policy'),options({}));c.observeAdvancedUiWrite(target,{method:'GET'});
    assert.equal(c.advancedUiWrites.length,0);pass('Lab seed requests and unrelated methods are not captured as UI Advanced writes');
  }
  {
    const c=observer(),calls=[],o=options({dhcpv6_enabled:false,router_advertisements_enabled:false});
    Object.assign(c,{w:{},base:'http://127.0.0.1',fetch:(url,opts)=>{calls.push({url,opts});return Promise.resolve('forwarded');},networkBusyResponses:0,networkReadAttempts:0,networkMutationAttempts:0,rejectNetworkMutation:false});
    const a=source.indexOf('w.fetch=(url,options)=>'),b=source.indexOf(';w.setInterval=',a);assert(a>0&&b>a);
    vm.runInContext(source.slice(a,b),c);assert.equal(await c.w.fetch('/api/advanced',o),'forwarded');
    assert.equal(calls.length,1);assert.equal(calls[0].opts,o);assert.equal(calls[0].url.href,target.href);assert(c.explicitDisabledAdvancedUiWrite());
    const oldA=before.indexOf('w.fetch=(url,options)=>'),oldB=before.indexOf(';w.setInterval=',oldA);
    assert.equal(source.slice(a,b).replace('observeAdvancedUiWrite(target,options);',''),before.slice(oldA,oldB));
    pass('Actual window.fetch shim forwards exactly once with original options; all prior network handling is byte-identical');
  }

  const seedStart=source.indexOf('  async function seedLegacyDisabledIpv6('),seedEnd=source.indexOf('\n  }\n  await seedLegacyDisabledIpv6(',seedStart);
  assert(seedStart>0&&seedEnd>seedStart);const seedSource=source.slice(seedStart,seedEnd+4);
  async function runSeed({live=false,normalize=false,wrongRow=false}={}){
    const calls=[],rendered={interval:30};let saved={revision:42,advanced:{dhcpv6_enabled:false,router_advertisements_enabled:false,ipv6:[{enabled:false,ra_interval:30}]}};
    const context={structuredClone,advancedUiWrites:[{previous:true}],api:async(route,method='GET',body)=>{
      calls.push({route,method});
      if(route==='/firewall')return {live_enforcement:live};
      if(route==='/snapshot')return {policy:structuredClone(saved)};
      if(route==='/policy'&&method==='PUT'){
        assert.equal(body.expected_revision,42);assert(!Object.hasOwn(body.policy.advanced,'dhcpv6_enabled'));assert(!Object.hasOwn(body.policy.advanced,'router_advertisements_enabled'));
        saved=structuredClone(body.policy);if(normalize)saved.advanced.dhcpv6_enabled=false;
        if(wrongRow)saved.advanced.ipv6[0].enabled=true;
        return {commit_id:'synthetic-commit'};
      }
      if(route==='/policy/confirm'&&method==='POST'){assert.equal(body.id,'synthetic-commit');return {confirmed:true};}
      throw new Error('Unexpected route');
    },nav:async p=>assert.equal(p,'dhcpv6'),click:async selector=>assert.equal(selector,'#refresh'),d:{querySelector:()=>({textContent:'Enable entry',closest:()=>({textContent:`RA interval ${rendered.interval} s`})})},until:async predicate=>{assert.equal(predicate(),false);rendered.interval=201;assert.equal(predicate(),true);}};
    vm.createContext(context);vm.runInContext(seedSource,context);
    await context.seedLegacyDisabledIpv6(201);return {context,calls,saved};
  }
  {
    const {context,calls,saved}=await runSeed();
    assert.deepEqual(calls,[{route:'/firewall',method:'GET'},{route:'/snapshot',method:'GET'},{route:'/policy',method:'PUT'},{route:'/policy/confirm',method:'POST'},{route:'/snapshot',method:'GET'}]);
    assert.equal(saved.advanced.ipv6[0].ra_interval,201);assert.equal(context.advancedUiWrites.length,0);
    pass('Actual seed helper uses one lab policy mutation and one confirmation, verifies omitted state and rejects stale rendered interval');
  }
  {
    await assert.rejects(runSeed({live:true}),/requires the lab controller/);pass('Seed refuses a live controller before any policy mutation');
  }
  {
    await assert.rejects(runSeed({normalize:true}),/did not retain omitted/);pass('Seed rejects normalized flags instead of falsely claiming a legacy snapshot');
  }
  {
    await assert.rejects(runSeed({wrongRow:true}),/distinct disabled entry/);pass('Seed refuses an enabled saved entry even if the synthetic row display is disabled');
  }
  assert.equal((source.match(/check\(/g)||[]).length,(before.match(/check\(/g)||[]).length);
  assert.equal((source.match(/check\(explicitDisabledAdvancedUiWrite\(\)/g)||[]).length,3);
  for(const interval of [201,202,203])assert(source.includes(`await seedLegacyDisabledIpv6(${interval});`));
  pass('All three editor assertions require outgoing flags and retain distinct refresh seeds; check-call inventory is unchanged');
  const result={schema:1,result:'PASS',scope:'Inert extracted fixture functions and actual fetch shim with synthetic dependencies; no controller, network, served DOM, Cargo or guest',checks:records.length,records,inputs:{before_sha256:sha(before),proposed_sha256:sha(source),controls_sha256:sha(fs.readFileSync(__filename))},limits:['These controls qualify fixture observation/setup logic only, not production API, served UI or native service behavior.','The future real-DOM run must use a freshly qualified matching controller.']};
  fs.writeFileSync(path.join(here,'CONTROLS.json'),JSON.stringify(result,null,2)+'\n');console.log(JSON.stringify({result:result.result,checks:result.checks}));
})().catch(error=>{console.error(error.stack);process.exitCode=1;});
