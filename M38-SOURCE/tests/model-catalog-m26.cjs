const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const services = JSON.parse(fs.readFileSync('src/model_catalog.json','utf8'));
const source = fs.readFileSync('web/app.js','utf8');
const code = source.slice(source.indexOf('  let modelServices;'),source.indexOf('  function addProvider()'));
let change;
const context = vm.createContext({
  api: async path => { assert.equal(path,'/providers/catalog'); return {presets:services}; },
  document:{addEventListener:(event,handler)=>{assert.equal(event,'change');change=handler;}},
  esc: String
});
vm.runInContext(code,context);
(async () => {
  await vm.runInContext('loadModelCatalog()',context);
  const options = vm.runInContext('presetOptions()',context);
  assert.ok(vm.runInContext("taskField('malware')",context).includes('value="malware" selected'));
  let count=0;
  for(const [id,service] of Object.entries(services)){
    for(const model of service.models){
      assert.ok(options.includes(id+'|'+model));
      const fields=Object.fromEntries(['kind','base_url','model','id','api_key_env','http','openai_token_parameter','structured_output'].map(k=>[k,{}]));
      change({target:{id:'model-preset',value:id+'|'+model,form:{elements:fields}}});
      assert.equal(fields.model.value,service.custom_model?'':model);
      assert.equal(fields.structured_output.checked,service.structured!==false);
      assert.equal(fields.kind.value,service.kind);
      assert.match(fields.id.value,/^[A-Za-z0-9_-]{1,64}$/);
      assert.equal(fields.http.checked,id==='ollama');
      if(service.url) assert.equal(new URL(fields.base_url.value).protocol,id==='ollama'?'http:':'https:');
      else assert.equal(fields.base_url.value,'');
      assert.equal(fields.api_key_env.value,service.key);
      count++;
    }
  }
  assert.equal(services.copilot.kind,'copilot_studio');
  assert.ok(services.xai.models.some(m=>m.startsWith('grok-')));
  assert.ok(services.claude.models.some(m=>m.startsWith('claude-')));
  console.log('Verified '+count+' model presets across '+Object.keys(services).length+' services.');
})().catch(e=>{console.error(e);process.exitCode=1;});
