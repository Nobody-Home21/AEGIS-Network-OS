'use strict';
// Inspect the actual test observer body; exercise only synthetic fetch results.
// No controller, network request, application mutation or native command runs.
const fs = require('node:fs');
const vm = require('node:vm');
const crypto = require('node:crypto');
const path = require('node:path');
const root = process.argv[2];
const output = process.argv[3];
if (!root || !output) throw new Error('usage: node check-dom-status-observers.cjs REPOSITORY OUTPUT');
const cases = [
  {name: 'success', responses: [{ok:true,status:200,value:{ok:1}}], attempts:1, delays:[], pass:true},
  {name: 'bounded busy reads recover', responses: [0,0,0,1], attempts:4, delays:[50,100,150], pass:true},
  {name: 'exhausted busy read fails', responses: [0,0,0,0], attempts:4, delays:[50,100,150], pass:false},
  {name: 'different status fails once', responses: [{ok:false,status:400,value:{error:'network settings are busy; retry'}}], attempts:1, delays:[], pass:false},
  {name: 'different error fails once', responses: [{ok:false,status:422,value:{error:'invalid topology'}}], attempts:1, delays:[], pass:false},
  {name: 'POST is never replayed', method:'POST', responses:[0], attempts:1, delays:[], pass:false},
  {name: 'PUT is never replayed', method:'PUT', responses:[0], attempts:1, delays:[], pass:false},
  {name: 'DELETE is never replayed', method:'DELETE', responses:[0], attempts:1, delays:[], pass:false},
  {name: 'other GET route fails once', route:'/snapshot', responses:[0], attempts:1, delays:[], pass:false},
  {name: 'invalid JSON fails once', responses:[{jsonError:true}], attempts:1, delays:[], pass:false},
  {name: 'transport failure fails once', responses:[{transportError:true}], attempts:1, delays:[], pass:false},
];
(async()=>{
  const results=[];
  for(const name of ['console-m04-dom.cjs','core-m05-dom.cjs']) {
    const bytes=fs.readFileSync(path.join(root,'tests',name));
    const source=bytes.toString('utf8');
    const match=source.match(/^async function api\(route,method='GET',body\)\{[^\n]+\}$/m);
    if(!match) throw new Error(`missing unique single-line API helper: ${name}`);
    for(const test of cases) {
      let attempts=0,error=null,value=null;const delays=[],commands=[];
      const context=vm.createContext({base:'http://fixture.invalid',token:'fixture',Error,JSON,
        delay:async ms=>delays.push(ms),
        fetch:async (url,options)=>{
          commands.push({url,method:options.method,body:options.body});
          const item=test.responses[attempts++];
          if(item===undefined) throw new Error('unexpected extra request');
          if(item.transportError) throw new Error('synthetic network failure');
          const response=item===0?{ok:false,status:422,value:{error:'network settings are busy; retry'}}:
            item===1?{ok:true,status:200,value:{ok:1}}:item;
          return {ok:response.ok,status:response.status,json:async()=>{
            if(response.jsonError) throw new Error('synthetic JSON failure');
            return response.value;
          }};
        }});
      vm.runInContext(match[0]+'\nthis.observer=api;',context);
      try {value=await context.observer(test.route||'/network',test.method||'GET',{fixture:1});}
      catch(e){error=String(e.message);}
      if(attempts!==test.attempts||JSON.stringify(delays)!==JSON.stringify(test.delays)||(!error)!==test.pass)
        throw new Error(JSON.stringify({suite:name,test:test.name,attempts,delays,error,value}));
      if(commands.some(c=>c.method!==(test.method||'GET')||c.body!=='{"fixture":1}'))
        throw new Error('observer changed a request');
      results.push({suite:name,case:test.name,result:'PASS',attempts,delays,
        script_sha256:crypto.createHash('sha256').update(bytes).digest('hex')});
    }
  }
  const report={result:'PASS',passed:results.length,failed:0,cases:results,
    scope:'Synthetic control of the exact diagnostic observer; no native or UI qualification.'};
  fs.writeFileSync(output,JSON.stringify(report,null,2)+'\n',{flag:'wx'});
  process.stdout.write(JSON.stringify({result:report.result,passed:report.passed,failed:report.failed})+'\n');
})().catch(error=>{process.stderr.write(error.stack+'\n');process.exitCode=1;});
