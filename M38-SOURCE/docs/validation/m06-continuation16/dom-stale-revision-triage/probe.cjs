'use strict';
// Diagnostic only. Product/source test files remain untouched. The barrier case
// transforms one test wait in memory and never counts as a frozen-suite gate.
const fs=require('node:fs'),path=require('node:path'),Module=require('node:module');
const base='/workspace/scratch/b970c68c70bb';
const filename=base+'/aegis-checkpoint15/aegis-network-os/tests/browser-smoke-dom.cjs';
const output=process.env.AEGIS_UI_REPORT_DIR;
const mode=process.env.AEGIS_TRIAGE_MODE;
fs.mkdirSync(output,{recursive:true});
const trace=path.join(output,'revision-trace.jsonl');
const started=performance.now();let rollbackDone=false;
const record=value=>fs.appendFileSync(trace,JSON.stringify({ms:Number((performance.now()-started).toFixed(3)),...value})+'\n');
const nativeFetch=globalThis.fetch;
globalThis.fetch=async(input,options)=>{
 const url=new URL(input),method=options?.method||'GET',ui=options?.cache==='no-store';
 const interesting=url.pathname.startsWith('/api/detection');
 let request;
 if(interesting&&options?.body){try{const value=JSON.parse(options.body);request={expected_revision:value.expected_revision,candidate_id:value.candidate_id,source_ids:value.sources?.map(x=>x.id)};}catch{}}
 if(interesting)record({event:'request',actor:ui?'ui':'test',method,path:url.pathname,request});
 const response=await nativeFetch(input,options);
 let value;
 if(interesting){try{value=await response.clone().json();}catch{}record({event:'response_received',actor:ui?'ui':'test',method,path:url.pathname,status:response.status,revision:value?.revision,active_id:value?.active_id,error:value?.error});}
 if(ui&&method==='POST'&&url.pathname==='/api/detection/rollback'&&response.ok)rollbackDone=true;
 if(ui&&method==='GET'&&url.pathname==='/api/detection'&&rollbackDone){
  record({event:'explicit_latency_start',path:url.pathname,milliseconds:250});
  await new Promise(resolve=>setTimeout(resolve,250));
  record({event:'explicit_latency_end',path:url.pathname});
 }
 if(interesting)record({event:'response_delivered',actor:ui?'ui':'test',method,path:url.pathname,status:response.status,revision:value?.revision});
 return response;
};
let source=fs.readFileSync(filename,'utf8');
const original="  assert((await api('/detection')).active_id===firstRules.candidate_id,'Rollback restores the exact earlier managed ruleset');\n  await waitFor(()=>text().includes('Signature')||!document.querySelector('[data-action=\"rule-activate\"]'),'Detection refresh settles');";
const replacement="  const rolledBackRules=await api('/detection');\n  assert(rolledBackRules.active_id===firstRules.candidate_id,'Rollback restores the exact earlier managed ruleset');\n  await waitFor(()=>[...document.querySelectorAll('.detection-stats .stat')].find(stat=>stat.querySelector('span')?.textContent==='Rules revision')?.querySelector('strong')?.textContent===String(rolledBackRules.revision),'Detection refresh reaches the rolled-back revision');";
if(!source.includes(original))throw new Error('Exact reviewed test transition not found');
if(mode==='rendered_revision_barrier')source=source.replace(original,replacement);
else if(mode!=='original_wait')throw new Error('Unknown diagnostic mode');
fs.writeFileSync(path.join(output,'DIAGNOSTIC-SCOPE.json'),JSON.stringify({diagnostic_only:true,mode,product_modified:false,frozen_test_modified:false,source_path:filename,source_sha256:require('node:crypto').createHash('sha256').update(fs.readFileSync(filename)).digest('hex'),executed_test_source_sha256:require('node:crypto').createHash('sha256').update(source).digest('hex'),original_wait:original,barrier_replacement:mode==='rendered_revision_barrier'?replacement:null,explicit_latency:'250 ms on UI detection status reads after rollback response; test API reads remain direct',qualifies_original_frozen_test:false},null,2));
const test=new Module(filename,module);test.filename=filename;test.paths=Module._nodeModulePaths(path.dirname(filename));test._compile(source,filename);
