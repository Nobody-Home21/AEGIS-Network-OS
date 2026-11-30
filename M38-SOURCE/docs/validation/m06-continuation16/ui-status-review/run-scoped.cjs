'use strict';
// Run only the explicitly injected-observation presentation scope from the
// current security DOM suite. No controller, native process or network changes.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),{JSDOM,VirtualConsole}=require('jsdom');
const root=path.resolve(__dirname,'../../../..'),checks=[],errors=[];
const inputs=['web/security-ui.js','web/app.js','web/index.html','tests/security-m06-dom.cjs','config/example-policy.json','package-lock.json','docs/validation/m06-continuation16/ui-status-review/run-scoped.cjs'];
const sources=Object.fromEntries(inputs.map(name=>[name,fs.readFileSync(path.join(root,name),'utf8')]));
const hashes=()=>inputs.map(name=>({path:name,sha256:crypto.createHash('sha256').update(fs.readFileSync(path.join(root,name))).digest('hex')}));
const before=hashes(),virtualConsole=new VirtualConsole();virtualConsole.on('jsdomError',error=>errors.push(error.message));
const dom=new JSDOM(sources['web/index.html'],{url:'http://127.0.0.1',runScripts:'outside-only',pretendToBeVisual:true,virtualConsole}),w=dom.window;
w.structuredClone=structuredClone;w.TextEncoder=TextEncoder;w.TextDecoder=TextDecoder;w.setInterval=()=>1;w.matchMedia=()=>({matches:false});
w.fetch=()=>{throw new Error('This scoped presentation test must not make network requests');};
w.eval(sources['web/security-ui.js']);const factory=w.createSecurityWorkspace;let context;
w.createSecurityWorkspace=value=>{context=value;return factory(value);};w.eval(sources['web/app.js']);
const test=sources['tests/security-m06-dom.cjs'],start=test.indexOf('async function checkNativeServiceRendering('),end=test.indexOf('\n(async()=>{',start);
if(start<0||end<0)throw new Error('The explicit detached test scope was not found');
const check=(ok,name,scope)=>{if(!ok)throw new Error(name);checks.push({name,result:'PASS',scope});};
const run=new Function('structuredClone','check',`${test.slice(start,end)}; return checkNativeServiceRendering;`)(structuredClone,check);
const policy=JSON.parse(sources['config/example-policy.json']);
// These are UI fixture fields, not a native-valid policy or an activation.
policy.management.ssh={authorized_keys:[],password_authentication:false};
policy.utm={enabled:false,antivirus:{enabled:true,automatic_updates:false,update_checks_per_day:12},redis:{enabled:false}};
(async()=>{
 await run(factory,context,policy,{},w.document);
 if(errors.length)throw new Error(errors.join('; '));
 const after=hashes();if(JSON.stringify(before)!==JSON.stringify(after))throw new Error('Scoped inputs changed during execution');
 const result={result:'PASS',scope:'Source JavaScript with application helpers; detached DOM and injected native observations only',runtime:{node:process.version,jsdom:require('jsdom/package.json').version},passed:checks.length,failed:0,checks,errors,inputs:before,inputs_unchanged:true,limitations:['No current controller build qualification','No browser pixel geometry or CSP execution','No native socket or process ownership proof','No kernel link or VPN handshake proof','No installed appliance evidence']};
 fs.writeFileSync(path.join(__dirname,'RESULTS.json'),JSON.stringify(result,null,2)+'\n');console.log(JSON.stringify({result:result.result,passed:result.passed}));
})().catch(error=>{fs.writeFileSync(path.join(__dirname,'FAILED.json'),JSON.stringify({result:'FAIL',error:error.stack,checks,errors,inputs:before},null,2)+'\n');console.error(error.stack);process.exitCode=1;}).finally(()=>w.close());
