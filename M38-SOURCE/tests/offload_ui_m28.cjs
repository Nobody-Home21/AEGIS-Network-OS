const fs = require('node:fs'), vm = require('node:vm'), assert = require('node:assert/strict');
const app = fs.readFileSync('web/app.js','utf8');
const start = app.indexOf('  function nicFeatureRows('), end = app.indexOf('  async function nicDialog',start);
const context = vm.createContext({esc:s=>String(s).replaceAll('<','&lt;'),badge:s=>s});
vm.runInContext(app.slice(start,end),context);
function row(active,enable_blockers,disable_blockers) {
  return context.nicFeatureRows({available:true,features:[{label:'Receive checksum',feature:'rx-checksum',
    explanation:'NIC validates checksums',active,enable_blockers,disable_blockers}]});
}
assert.match(row(false,[],['already off']),/data-on="true"\s*>Enable/);
assert.match(row(true,['already on'],[]),/data-on="false"\s*>Disable/);
assert.match(row(true,[],['GRO depends on this']),/GRO depends on this[\s\S]*disabled/);
assert.match(row(false,['<absent>'],[]),/&lt;absent>[\s\S]*disabled/);
assert.match(row(null,['Unsupported driver'],[]),/Unavailable[\s\S]*disabled/);
assert.match(context.nicFeatureRows({available:false,reason:'Requires live appliance'}),/Requires live appliance/);
console.log('Offload UI passed six direction, availability, dependency and escaping checks.');
