'use strict';
const assert = require('node:assert/strict');
global.window = {};
require('../web/behavior-ui.js');
const model = {schema:1,enabled:true,rows:[],as_of:150,active:0,stale:0,monitoring:0,elevated:0,warming:0};
const response = {schema:1,quorum:3,ttl:90,active:1,decisions:[{host:'2001:db8::1',zone:'lan',status:'active',time:140,expires_at:230,
  reason:'anomaly <img>',explanation:'policy passed',evidence_ids:['alert-A','alert-B','alert-C']}]};
const status = {behavior:model,autonomous_response:response,autonomy_mode:'autonomous',live_enforcement:true};
const state = {status,snapshot:{providers:[],evidence:[]}};
const escape = s => String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
const view = window.createBehaviorWorkspace({state,esc:escape,heading:t=>t,when:t=>String(t),empty:t=>t,badge:escape});
function shows(text) {assert.ok(view.render().includes(text),text);}
shows('Waiting for flow sensor');
status.telemetry={flow_sample:{present:true,last_poll:145,excluded_records:0,skipped_bytes:0}};
shows('Waiting for host traffic');
model.active=1;
shows('Monitoring for corroboration'); shows('at least 3'); shows('90 seconds'); shows('Expires 230');
shows('2001:db8::1'); shows('alert-C'); shows('anomaly &lt;img&gt;'); assert.ok(!view.render().includes('<img>'));
status.frozen=true; shows('Frozen'); status.frozen=false;
status.pending_policy={}; shows('Awaiting policy confirmation'); status.pending_policy=null;
status.mutation_blocked=true; shows('Recovery required'); status.mutation_blocked=false;
status.autonomy_mode='assist'; shows('Autonomous mode off'); status.autonomy_mode='autonomous';
model.enabled=false; shows('Learning paused'); shows('2001:db8::1'); model.enabled=true;
status.live_enforcement=false; shows('Lab simulation'); response.retry_after=200; shows('may retry after 200');
response.decisions=[]; shows('No behavioral response decisions retained.');
delete status.autonomous_response; assert.ok(!view.render().includes('Autonomous response'));
console.log('PASS autonomous response UI states, receipt rendering, escaping and older status compatibility');
status.autonomous_response=response; response.last_pass_failed=true; shows('Response pass failed');
