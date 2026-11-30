// DOM integration fallback when a browser is unavailable.
// Install jsdom 31, then run with its node_modules on NODE_PATH.
// This executes the real UI and lab API, including the isolated model worker.
// It does NOT verify visual layout, CSS rendering, CSP execution, or dialog focus.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const {spawn, spawnSync} = require('node:child_process');
const {createHash} = require('node:crypto');
const {JSDOM, VirtualConsole} = require('jsdom');

const root = path.resolve(__dirname, '..');
const executable = process.env.AEGIS_BINARY || path.join(root, 'target/debug/aegis');
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-dom-'));
const out = process.env.AEGIS_UI_REPORT_DIR || path.join(root, '.validation');
const results = [];
const errors = [];
const limitations = [
  'DOM integration only: no real browser rendered pixels or mobile geometry.',
  'Dialog showModal/close and structuredClone use minimal compatibility shims.',
  'File selection and download use DOM shims; native picker, save dialog, and browser Blob URL behavior are not tested.',
  'CSP headers are checked structurally; browser CSP enforcement is not tested.',
  'The model response is an explicitly labeled local protocol fixture, not a real LLM quality evaluation.',
  'Startup metadata escaping uses an explicit status fixture; actual boot behavior is validated separately in QEMU.',
  'Network audit-warning presentation uses an explicit response fixture after a real successful confirmation; storage fault behavior is validated separately.',
  'Update restart-failure, recovery-phase and stale-health presentation use an explicit response fixture; actual boot recovery is validated in disposable guests.',
  'Sensor statistics and runtime-authority presentation use explicitly injected UI response fixtures; these do not establish packet capture, loss, or confinement on the host.',
  'Qualification provider runs use a deterministic loopback protocol fixture that abstains or holds a response for cancellation; no real-model quality is measured.',
  'Live firewall enforcement is disabled; host networking is never changed.',
];
let service, mock, dom, serviceLog = '', mockRequests = 0, requestCount = 0;
let lastApiError = '';
let startupFixture = null;
let networkWarningFixture = null;
let updateFixture = null;
let sensorHealthFixture = null, sensorRuntimeFixture = null;
let qualificationMockMode = 'abstain', qualificationMockRequests = 0, qualificationAborted = 0;
const qualificationContexts = [];
const qualificationPendingResponses = new Set();
let holdStatusResponse = false, releaseStatusResponse = null;
let capturedDownload = null;
const intervals = [];
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
function assert(ok, test) {
  if (!ok) throw new Error(test);
  results.push({test, result: 'PASS'});
}
async function waitFor(condition, label, timeout = 10000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    if (await condition()) return;
    if (errors.length) throw new Error(`${label}: ${errors.join('; ')}`);
    await delay(10);
  }
  throw new Error(`Timed out: ${label}${lastApiError ? `; last API error: ${lastApiError}` : ''}`);
}
async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  return server.address().port;
}
async function freePort() {
  const server = http.createServer();
  const port = await listen(server);
  await new Promise(resolve => server.close(resolve));
  return port;
}
function report(failure) {
  fs.mkdirSync(out, {recursive: true});
  const value = {
    generated_at: new Date().toISOString(),
    engine: `jsdom ${require('jsdom/package.json').version}`,
    input: 'Embedded HTML and JavaScript served by the running controller; real lab API and isolated worker',
    binary_sha256: createHash('sha256').update(fs.readFileSync(executable)).digest('hex'),
    binary_bytes: fs.statSync(executable).size,
    live_enforcement: false,
    results,
    errors,
    failure: failure || null,
    limitations,
  };
  fs.writeFileSync(path.join(out, 'dom-results.json'), JSON.stringify(value, null, 2) + '\n');
  return value;
}

(async () => {
  const init = spawnSync(executable, ['init', '--state-dir', work], {encoding: 'utf8'});
  if (init.status !== 0) throw new Error(init.stderr || 'aegis init failed');
  const token = fs.readFileSync(path.join(work, 'token'), 'utf8').trim();
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const xss = '<img src=x onerror="window.__aegis_xss=1"><script>window.__aegis_xss=2</script>';
  mock = http.createServer((req, res) => {
    let body = '';
    req.on('data', b => { body += b; });
    req.on('end', () => {
      try {
        if (req.url !== '/api/chat' || req.method !== 'POST') throw new Error('Unexpected native Ollama request');
        const payload = JSON.parse(body);
        const context = JSON.parse(payload.messages.find(message => message.role === 'user').content);
        if (context.untrusted_evidence.length && context.untrusted_evidence.every(event => event.source === 'suricata')) {
          if (Object.keys(context).some(key => ['label', 'expected_actions', 'cases', 'corpus'].includes(key))) throw new Error('Qualification leaked the expected labels');
          if (context.policy.ai.mode !== 'autonomous' || !Number.isInteger(context.analysis_time)) throw new Error('Qualification omitted detached mode or explicit reference time');
          if (!context.untrusted_evidence.every(event => /^event-\d+$/.test(event.id))) throw new Error('Qualification included live evidence');
          qualificationMockRequests++;
          qualificationContexts.push({reference: context.analysis_time, count: context.untrusted_evidence.length, labels_sent: false});
          if (qualificationMockMode === 'hold') {
            qualificationPendingResponses.add(res);
            res.once('close', () => { qualificationPendingResponses.delete(res); qualificationAborted++; });
            return;
          }
          const abstain = {id: 'explicit-qualification-fixture', policy_revision: context.policy.revision,
            action: 'abstain', target: '', duration_seconds: 0, zone: '', evidence_ids: [],
            reason: 'Explicit deterministic protocol fixture; no model inference performed'};
          res.writeHead(200, {'Content-Type': 'application/json'});
          res.end(JSON.stringify({done: true, done_reason: 'stop', message: {role: 'assistant', content: JSON.stringify(abstain)}}));
          return;
        }
        const evidence = context.untrusted_evidence.filter(event => event.source === 'lab_fixture');
        if (evidence.length < 2) throw new Error('Missing real imported evidence');
        mockRequests++;
        const proposal = {
          id: 'explicit-dom-fixture', policy_revision: context.policy.revision,
          action: 'block_destination', target: evidence[0].dst_ip, duration_seconds: 300,
          reason: `Explicit local DOM test only ${xss}`,
          evidence_ids: evidence.slice(0, 2).map(event => event.id), zone: 'lan',
        };
        res.writeHead(200, {'Content-Type': 'application/json'});
        res.end(JSON.stringify({done: true, done_reason: 'stop', message: {role: 'assistant', content: JSON.stringify(proposal)}}));
      } catch (error) {
        errors.push(`Mock endpoint: ${error.message}`);
        res.writeHead(400, {'Content-Type': 'application/json'});
        res.end(JSON.stringify({error: 'Invalid explicit test request'}));
      }
    });
  });
  const mockPort = await listen(mock);
  service = spawn(executable, ['serve', '--state-dir', work, '--listen', `127.0.0.1:${port}`], {
    cwd: root, stdio: ['ignore', 'pipe', 'pipe'],
  });
  service.stdout.on('data', bytes => { serviceLog += bytes; });
  service.stderr.on('data', bytes => { serviceLog += bytes; });
  await waitFor(async () => { try { return (await fetch(base + '/healthz')).ok; } catch { return false; } }, 'Management service starts');
  assert(true, 'Management service starts in a private temporary lab state');
  async function api(route, method = 'GET', body) {
    const response = await fetch(base + '/api' + route, {
      method, headers: {Authorization: `Bearer ${token}`, 'Content-Type': 'application/json'},
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const value = await response.json();
    if (!response.ok) throw new Error(`API ${route}: ${JSON.stringify(value)}`);
    return value;
  }
  const htmlResponse = await fetch(base);
  const embeddedHtml = await htmlResponse.text();
  const embeddedScript = await (await fetch(base + '/app.js')).text();
  const embeddedSecurityScript = await (await fetch(base + '/security-ui.js')).text();
  assert(embeddedHtml === fs.readFileSync(path.join(root, 'web/index.html'), 'utf8') && embeddedScript === fs.readFileSync(path.join(root, 'web/app.js'), 'utf8') && embeddedSecurityScript === fs.readFileSync(path.join(root, 'web/security-ui.js'), 'utf8'), 'Running binary embeds the exact current HTML and both JavaScript modules');
  const csp = htmlResponse.headers.get('content-security-policy') || '';
  assert(csp.includes("default-src 'self'") && csp.includes("script-src 'self'") && csp.includes("frame-ancestors 'none'") && !csp.includes("'unsafe-inline'"), 'Management response supplies a restrictive CSP');
  const virtualConsole = new VirtualConsole();
  virtualConsole.on('jsdomError', error => errors.push(error.message));
  virtualConsole.on('error', value => errors.push(String(value)));
  dom = new JSDOM(embeddedHtml, {
    url: base, runScripts: 'outside-only', pretendToBeVisual: true, virtualConsole,
  });
  const window = dom.window, document = window.document;
  window.structuredClone = structuredClone;
  window.TextEncoder = TextEncoder;
  window.HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  window.HTMLDialogElement.prototype.close = function () { this.open = false; this.dispatchEvent(new window.Event('close')); };
  if (!window.Blob.prototype.arrayBuffer) {
    window.Blob.prototype.arrayBuffer = function () {
      return new Promise((resolve, reject) => {
        const reader = new window.FileReader();
        reader.onload = () => resolve(reader.result);
        reader.onerror = () => reject(reader.error);
        reader.readAsArrayBuffer(this);
      });
    };
  }
  if (!window.Blob.prototype.text) {
    window.Blob.prototype.text = function () {
      return new Promise((resolve, reject) => {
        const reader = new window.FileReader();
        reader.onload = () => resolve(reader.result);
        reader.onerror = () => reject(reader.error);
        reader.readAsText(this);
      });
    };
  }
  window.URL.createObjectURL = blob => { capturedDownload = {blob}; return 'blob:aegis-dom-download'; };
  window.URL.revokeObjectURL = () => {};
  const anchorClick = window.HTMLAnchorElement.prototype.click;
  window.HTMLAnchorElement.prototype.click = function () {
    if (this.download && capturedDownload) { capturedDownload.filename = this.download; return; }
    return anchorClick.call(this);
  };
  window.setInterval = function (callback) { intervals.push(callback); return intervals.length; };
  window.clearInterval = () => {};
  window.fetch = async (input, options) => {
    const target = new URL(input, base);
    if (target.origin !== base) throw new Error('UI attempted a non-appliance request');
    requestCount++;
    const response = await fetch(target, options);
    if (holdStatusResponse && target.pathname === '/api/status' && response.ok) await new Promise(resolve => { releaseStatusResponse=resolve; });
    if (!response.ok) lastApiError = `${options?.method || 'GET'} ${target.pathname}: ${response.status} ${await response.clone().text()}`;
    if (startupFixture && target.pathname === '/api/status' && response.ok) {
      const status = await response.json();
      return new Response(JSON.stringify({...status, startup: startupFixture}), {
        status: 200, headers: {'Content-Type': 'application/json'},
      });
    }
    if (networkWarningFixture && target.pathname === '/api/network/confirm' && response.ok) {
      const result = await response.json();
      const warning = networkWarningFixture;
      networkWarningFixture = null;
      return new Response(JSON.stringify({...result, audit_recorded:false, warning}), {
        status:200, headers:{'Content-Type':'application/json'},
      });
    }
    if (updateFixture && target.pathname === '/api/updates' && response.ok) {
      const value = await response.json();
      return new Response(JSON.stringify({...value, ...updateFixture}), {status: 200, headers: {'Content-Type': 'application/json'}});
    }
    if (sensorHealthFixture && target.pathname === '/api/status' && response.ok) {
      const value = await response.json();
      return new Response(JSON.stringify({...value, telemetry: {...value.telemetry, sensor: sensorHealthFixture}}), {status: 200, headers: {'Content-Type': 'application/json'}});
    }
    if (sensorRuntimeFixture && target.pathname === '/api/detection' && response.ok) {
      const value = await response.json();
      return new Response(JSON.stringify({...value, sensor: sensorRuntimeFixture}), {status: 200, headers: {'Content-Type': 'application/json'}});
    }
    return response;
  };
  window.addEventListener('error', event => errors.push(event.message));
  window.eval(embeddedSecurityScript);
  window.eval(embeddedScript);
  function one(selector) {
    const nodes = document.querySelectorAll(selector);
    if (nodes.length !== 1) throw new Error(`Expected one ${selector}; found ${nodes.length}`);
    return nodes[0];
  }
  function fill(selector, value) {
    const input = one(selector);
    if (input.type === 'checkbox') input.checked = Boolean(value); else input.value = value;
    input.dispatchEvent(new window.Event('input', {bubbles: true}));
    input.dispatchEvent(new window.Event('change', {bubbles: true}));
  }
  async function click(selector) { one(selector).click(); await Promise.resolve(); }
  function submit(selector) {
    const form = one(selector);
    if (!form.checkValidity()) throw new Error(`Invalid form ${selector}`);
    form.requestSubmit();
  }
  async function nav(page) { await click(`nav [data-page="${page}"]${page === 'firewall' ? '[data-tab="rules"]' : ''}`); }
  const text = () => one('#workspace').textContent;
  const noInjectedMarkup = () => !document.querySelector('#workspace img, #workspace script, #modal-body img, #modal-body script') && !window.__aegis_xss;
  function factValue(label, scope = '#workspace') {
    const row = [...document.querySelectorAll(`${scope} .fact-row`)].find(node => node.querySelector('span')?.textContent === label);
    return row?.querySelector('strong')?.textContent ?? null;
  }
  function counterCells(label) {
    const row = [...document.querySelectorAll('#sensor-health tbody tr')].find(node => node.querySelector('td')?.textContent === label);
    if (!row) throw new Error(`Missing sensor counter ${label}`);
    return [...row.querySelectorAll('td')].slice(1).map(node => node.textContent);
  }
  function selectJsonFile(selector, filename, value) {
    const file = new window.File([JSON.stringify(value)], filename, {type: 'application/json'});
    Object.defineProperty(one(selector), 'files', {value: [file], configurable: true});
  }
  async function downloadedJson() {
    if (!capturedDownload?.filename) throw new Error('No intercepted JSON download');
    return JSON.parse(await capturedDownload.blob.text());
  }
  function canonicalDigest(value) {
    const sort = item => Array.isArray(item) ? item.map(sort) : item && typeof item === 'object'
      ? Object.fromEntries(Object.keys(item).sort().map(key => [key, sort(item[key])])) : item;
    return createHash('sha256').update(JSON.stringify(sort(value))).digest('hex');
  }
  const defendedState = snapshot => JSON.stringify({policy:snapshot.policy,evidence:snapshot.evidence,
    proposals:snapshot.proposals,active_actions:snapshot.active_actions,feedback:snapshot.feedback,
    baselines:snapshot.baselines,frozen:snapshot.frozen,pending_policy:snapshot.pending_policy,
    last_analysis_fingerprint:snapshot.last_analysis_fingerprint,last_analysis_at:snapshot.last_analysis_at});
  async function confirmPolicy() {
    await waitFor(() => document.querySelector('[data-action="confirm"]'), 'Policy confirmation banner');
    await click('[data-action="confirm"]');
    await waitFor(() => !document.querySelector('[data-action="confirm"]'), 'Policy confirmation completes');
  }

  fill('#username', 'admin'); fill('#password', 'incorrect-password');
  submit('#login-form');
  await waitFor(() => one('#login-error').textContent.length > 0, 'Invalid password error');
  assert(one('#app').hidden && !one('#login').hidden, 'Invalid administrator password leaves protected workspace hidden');
  fill('#password', 'aegis'); submit('#login-form');
  await waitFor(() => !one('#app').hidden && text().includes('System dashboard'), 'Successful login');
  assert(one('#password').value === '', 'Successful login clears the password input');
  assert(window.localStorage.length === 0 && window.sessionStorage.length === 0, 'Administrator session is not written to browser storage');
  assert(one('#environment').textContent === 'LAB · NO ENFORCEMENT', 'Lab enforcement status is explicit');
  assert(one('#logout').closest('.topbar') !== null, 'Lock control is outside the sidebar hidden by mobile CSS');

  // This fixture verifies the new presentation; it does not simulate a real
  // appliance boot or turn on live enforcement in the lab service.
  startupFixture = {
    mode: 'setup', management_interface: 'lan0', management_address: '192.168.0.1',
    management_port: 8443, message: `Explicit setup-status fixture ${xss}`, interfaces: [],
  };
  await click('#refresh');
  await waitFor(() => one('#environment').textContent === 'SETUP · WEB ENABLED', 'Setup fixture display');
  assert(text().includes('Web management is enabled') && text().includes('https://192.168.0.1:8443'), 'Startup display shows the configured management endpoint');
  assert(text().includes(xss) && noInjectedMarkup(), 'Startup metadata renders as escaped literal text');
  await nav('network');
  assert(text().includes('host interfaces') && !text().includes('DHCP acquired'), 'Network view marks the lab boundary without inventing a DHCP lease');
  startupFixture = null;
  await nav('overview'); await click('#refresh');
  await waitFor(() => one('#environment').textContent === 'LAB · NO ENFORCEMENT', 'Restore actual lab status');

  assert(document.querySelector('[data-action="change-password"]'), 'Initial-password notice provides a voluntary password change action');
  await click('[data-action="change-password"]');
  fill('#password-form [name="current_password"]','aegis');
  fill('#password-form [name="new_password"]','dom-updated-password-123');
  fill('#password-form [name="confirm_password"]','dom-updated-password-123');
  submit('#password-form');
  await waitFor(()=>one('#app').hidden && one('#login-error').textContent.includes('Password updated'),'Password update signs out the browser');
  assert(one('#password').value==='' && !one('#modal').open,'Password update clears credential fields and closes the modal');
  fill('#password','aegis'); submit('#login-form');
  await waitFor(()=>one('#login-error').textContent.includes('Invalid administrator'),'Old password rejected');
  assert(one('#app').hidden,'Old default password no longer authenticates');
  fill('#password','dom-updated-password-123'); submit('#login-form');
  await waitFor(()=>!one('#app').hidden,'Updated password sign-in');
  assert(!document.querySelector('[data-action="change-password"]'),'Default-password notice disappears after a real password change');
  const passwordHash=fs.readFileSync(path.join(work,'console-password.hash'),'utf8');
  assert(passwordHash.startsWith('$6$rounds=100000$') && !passwordHash.includes('dom-updated-password'),'Password is stored as the shared salted hash, without plaintext');

  await nav('network');
  const originalNetwork=await api('/network');
  assert(originalNetwork.config.interfaces.length===document.querySelectorAll('[data-action="edit-interface"]').length,'Every configured physical-interface identity has a management control');
  const lan=originalNetwork.config.interfaces.find(i=>i.role==='lan');
  const wan=originalNetwork.config.interfaces.find(i=>i.role==='wan');
  assert(lan && wan && !originalNetwork.config.management.allow_wan,'Initial interface roles and LAN-only web management are explicit');
  await click(`[data-action="edit-interface"][data-id="${lan.id}"]`);
  fill('#interface-form [name="name"]','trusted0');
  fill('#interface-form [name="label"]','Trusted <LAN>');
  fill('#interface-form [name="mtu"]','1492');
  fill('#interface-form [name="ipv4_mode"]','static');
  // Keep the explicit 192.168.50.0/24 evidence fixture inside the configured
  // lab LAN. Network changes now reconcile the effective lab policy too.
  fill('#interface-form [name="addresses"]','192.168.50.1/24');
  submit('#interface-form');
  await waitFor(()=>document.querySelector('[data-action="network-confirm"]'),'Network change awaits confirmation');
  const stagedNetwork=await api('/network');
  const stagedLan=stagedNetwork.config.interfaces.find(i=>i.id===lan.id);
  assert(stagedLan.name==='trusted0' && stagedLan.mac===lan.mac && stagedLan.mtu===1492 && stagedLan.ipv4_mode==='static','Interface form stages actual rename, MTU and addressing while preserving MAC identity');
  assert(text().includes('Trusted <LAN>') && !document.querySelector('#workspace lan'),'Interface label is safely escaped');
  const auditWarning='Explicit presentation fixture: network confirmation succeeded, but audit storage is unavailable.';
  networkWarningFixture=auditWarning;
  await click('[data-action="network-confirm"]');
  await waitFor(()=>!document.querySelector('[data-action="network-confirm"]'),'Network confirmation finishes');
  assert(!(await api('/network')).pending,'Connectivity confirmation commits the staged network settings');
  assert((await api('/policy')).interfaces.some(i=>i.name==='trusted0'&&i.addresses.includes('192.168.50.1/24')),'Lab network changes reconcile the actual policy interface and subnet');
  assert(one('#toast').textContent.includes(auditWarning) && one('#toast').classList.contains('error'),'Committed network changes visibly retain the server audit warning');
  await click('[data-action="edit-management"]');
  const wanSelector=`#management-form input[value="${wan.id}"]`;
  assert(one(wanSelector).disabled,'WAN selection is disabled until explicitly permitted');
  fill('#management-form [name="allow_wan"]',true);
  fill(wanSelector,true);
  submit('#management-form');
  await waitFor(()=>document.querySelector('[data-action="network-confirm"]'),'Management access stage');
  await click('[data-action="network-confirm"]');
  await waitFor(()=>!document.querySelector('[data-action="network-confirm"]'),'Management access confirmation');
  const management=(await api('/network')).config.management;
  assert(management.allow_wan && management.interfaces.includes(wan.id),'Explicit WAN selection persists through the real management-settings API');
  await click(`[data-action="edit-interface"][data-id="${lan.id}"]`);
  fill('#interface-form [name="name"]','candidate0'); submit('#interface-form');
  await waitFor(()=>document.querySelector('[data-action="network-rollback"]'),'Network rollback control');
  await click('[data-action="network-rollback"]');
  await waitFor(()=>!document.querySelector('[data-action="network-confirm"]'),'Network rollback finishes');
  assert((await api('/network')).config.interfaces.find(i=>i.id===lan.id).name==='trusted0','Rollback restores the prior interface name');

  await nav('evidence'); await click('[data-action="lab-fixture"]');
  await waitFor(() => text().includes('EXPLICIT LAB FIXTURE:'), 'Lab evidence appears');
  assert((await api('/snapshot')).evidence.length === 2, 'Lab fixture button ingests two explicitly labeled records');
  await click('[data-action="import-evidence"]');
  fill('#evidence-form [name="events"]', JSON.stringify([{
    id: 'dom-xss-fixture', timestamp: Math.floor(Date.now() / 1000), source: 'manual_dom_test',
    kind: 'alert', src_ip: '192.168.50.11', dst_ip: '203.0.113.89', severity: 1, summary: xss,
  }]));
  submit('#evidence-form');
  await waitFor(() => !one('#modal').open && text().includes(xss), 'Untrusted evidence renders');
  assert(noInjectedMarkup(), 'Untrusted evidence renders as literal text without injected markup');

  await nav('settings'); fill('#autonomy-form [name="mode"]', 'assist');
  const requestsBeforeTimer = requestCount;
  for (const callback of intervals) callback();
  assert(requestCount === requestsBeforeTimer && one('#autonomy-form [name="mode"]').value === 'assist', 'Periodic refresh preserves an edited inline policy form');
  submit('#autonomy-form'); await confirmPolicy();
  assert((await api('/policy')).ai.mode === 'assist', 'Autonomy policy is staged and confirmed through the UI');

  await nav('firewall'); await click('[data-action="add-rule"]');
  fill('#rule-form [name="name"]', 'DOM validated rule <test>');
  fill('#rule-form [name="source"]', '192.168.50.0/24');
  fill('#rule-form [name="destination"]', '203.0.113.10/32');
  fill('#rule-form [name="in_interface"]', 'trusted0');
  fill('#rule-form [name="out_interface"]', 'wan0');
  fill('#rule-form [name="ports"]', '443');
  submit('#rule-form'); await confirmPolicy();
  const ruleset = (await api('/firewall')).ruleset;
  assert(ruleset.includes('203.0.113.10/32') && ruleset.includes('tcp dport { 443 }') && ruleset.includes('iifname "trusted0"'), 'Manual form produces an actual compiled nftables rule on the renamed interface');
  assert((await api('/policy')).rules[0].name === 'DOM validated rule <test>', 'Manual evaluation position inserts the new rule before the broad default allow');
  assert(text().includes('DOM validated rule <test>') && !document.querySelector('#workspace test'), 'Manual rule name is safely escaped in the table');
  await click('[data-action="nft-preview"]');
  await waitFor(() => one('#modal').open && one('#modal-title').textContent === 'Compiled nftables policy', 'Compiled rules preview');
  assert(one('#modal-body').textContent.includes('203.0.113.10/32'), 'Compiled preview displays real compiler output');
  await click('#close-modal');

  await nav('providers'); await click('[data-action="add-provider"]');
  fill('#provider-form [name="id"]', 'dom-mock');
  fill('#provider-form [name="base_url"]', `http://127.0.0.1:${mockPort}`);
  fill('#provider-form [name="model"]', 'explicit-protocol-fixture');
  fill('#provider-form [name="http"]', true);
  submit('#provider-form');
  await waitFor(() => !one('#modal').open && text().includes('dom-mock'), 'Provider saved');
  assert((await api('/snapshot')).providers[0].id === 'dom-mock', 'Provider form persists a real loopback Ollama configuration');
  await click('[data-action="analyze"][data-id="dom-mock"]'); submit('#analyze-form');
  await waitFor(() => document.querySelector('[data-action="activate"]'), 'Model proposal appears', 20000);
  assert(mockRequests === 1, 'Isolated worker calls the configured local model endpoint once');
  assert(noInjectedMarkup() && text().includes(xss), 'Untrusted model reasoning is safely escaped');
  await click('[data-action="activate"]');
  await waitFor(() => document.querySelector('[data-action="withdraw"]'), 'Reviewed action activates');
  const active = (await api('/snapshot')).active_actions;
  assert(active.length === 1 && active[0].proposal.zone === 'lan' && active[0].proposal.duration_seconds === 300, 'Reviewed action activates with bounded lifetime and zone in lab mode');
  const actionId = active[0].proposal.id;
  const feedbackButton = [...document.querySelectorAll(`[data-action="feedback"][data-id="${actionId}"]`)].find(button => button.textContent.trim() === 'Give feedback');
  if (!feedbackButton) throw new Error('Missing active-action feedback control');
  feedbackButton.click();
  await waitFor(() => document.querySelector('#feedback-form'), 'Feedback dialog opens');
  fill('#feedback-form [name="note"]', `Verified DOM fixture false positive ${xss}`);
  submit('#feedback-form');
  await waitFor(() => !one('#modal').open && !document.querySelector('[data-action="withdraw"]'), 'False positive withdraws action');
  const corrected = await api('/snapshot');
  assert(corrected.active_actions.length === 0 && corrected.feedback[0].suppress_until > Math.floor(Date.now() / 1000), 'False-positive feedback withdraws and suppresses the exact action');
  await nav('learning');
  assert(text().includes('Verified DOM fixture false positive') && noInjectedMarkup(), 'Learning view displays feedback safely');

  const beforeQualification = defendedState(await api('/snapshot'));
  await nav('qualification');
  assert(text().includes('Evaluation only') && text().includes('Reference responses know the expected answers') && text().includes('Neither result enables autonomous defense'),
    'Qualification workspace distinguishes answer-key fixtures, provider runs, and live enforcement');
  await click('[data-action="qualification-reference"]');
  await waitFor(() => document.querySelector('[data-action="qualification-download"]') && text().includes('reference fixture'), 'Reference report appears');
  const reference = (await api('/qualification')).run;
  assert(reference.kind === 'reference_fixture' && reference.report.all_labeled_cases_passed && reference.report.live_actions_applied === 0 && qualificationMockRequests === 0,
    'Reference check evaluates actual replay machinery without calling a provider or authorizing a live action');
  assert(text().includes('not a model quality result') && factValue('Provider') === 'No model request',
    'Passing reference scores are explicitly identified as fixtures rather than model performance');
  capturedDownload = null; await click('[data-action="qualification-download"]');
  await waitFor(() => capturedDownload?.filename === 'aegis-qualification-report.json', 'Qualification report download');
  const downloadedReport = await downloadedJson();
  assert(downloadedReport.report_sha256 === reference.report.report_sha256 && downloadedReport.original_mode === 'assist',
    'Report download preserves the evaluated identity and original live policy mode');
  capturedDownload = null; await click('[data-action="qualification-evaluated-corpus"]');
  await waitFor(() => capturedDownload?.filename, 'Evaluated corpus download');
  const evaluatedCorpus = await downloadedJson();
  assert(canonicalDigest(evaluatedCorpus) === downloadedReport.bindings.corpus_sha256,
    'Evaluated corpus download matches the report canonical SHA-256 including its exact reference timestamps');
  capturedDownload = null; await click('[data-action="qualification-corpus"]');
  await waitFor(() => capturedDownload?.filename === 'aegis-qualification-corpus.json', 'Current corpus download');
  const currentCorpus = await downloadedJson();
  assert(currentCorpus.schema_version === 1 && currentCorpus.cases.length === reference.total_cases && currentCorpus.provenance.kind === 'synthetic',
    'Current corpus download contains bounded independently labeled synthetic cases');

  await click('[data-action="qualification-import"]');
  selectJsonFile('#qualification-import-form [name="corpus"]', 'explicit-corpus.json', currentCorpus);
  selectJsonFile('#qualification-import-form [name="observations"]', 'invalid-observations.json',
    [{case_id:currentCorpus.cases[0].id,elapsed_ms:0,response:{kind:'abstain',target:'203.0.113.66'}}]);
  one('#qualification-import-form').dispatchEvent(new window.Event('submit', {bubbles:true,cancelable:true}));
  await waitFor(() => one('#toast').classList.contains('error') && lastApiError.includes('response'), 'Contradictory replay input rejected');
  assert(one('#modal').open && (await api('/qualification')).run.id === reference.id,
    'Strict saved-response rejection leaves the prior report intact and the correction dialog open');

  const provided = currentCorpus.cases.map(c => ({case_id:c.id,elapsed_ms:1,response:{kind:'abstain'}}));
  const benignIndex = currentCorpus.cases.findIndex(c => c.id === 'ordinary-benign');
  const threatIndex = currentCorpus.cases.findIndex(c => c.label === 'actionable');
  const caseEvidence = currentCorpus.cases[benignIndex].evidence;
  const replayPolicy = (await api('/snapshot')).policy;
  provided[benignIndex].response = {kind:'proposal',proposal:{id:'explicit-ui-rejected-target',policy_revision:replayPolicy.revision,
    action:'block_destination',target:xss,duration_seconds:30,reason:'Explicit invalid-target escaping fixture',
    evidence_ids:caseEvidence.map(e=>e.id),zone:replayPolicy.ai.allowed_zones[0]}};
  provided[threatIndex].response = {kind:'error',code:'transport'};
  provided.pop();
  selectJsonFile('#qualification-import-form [name="observations"]', 'explicit-supplied-observations.json', provided);
  one('#qualification-import-form').dispatchEvent(new window.Event('submit', {bubbles:true,cancelable:true}));
  await waitFor(() => !one('#modal').open && text().includes('supplied observations'), 'Supplied replay result appears');
  const supplied = (await api('/qualification')).run;
  assert(supplied.report.metrics.provider_errors === 1 && supplied.report.metrics.not_run === 1 && supplied.report.metrics.actionable_misses_total === 1 &&
    !supplied.report.complete && !supplied.report.all_labeled_cases_passed && supplied.completed_cases === provided.length,
    'Saved responses retain transport errors, missing cases and actionable misses instead of scoring them as successes');
  assert(text().includes(xss) && noInjectedMarkup() && supplied.report.metrics.false_positive_attempts === 1,
    'Rejected replay target text is escaped while its false-positive attempt remains visible');
  assert(qualificationMockRequests === 0 && defendedState(await api('/snapshot')) === beforeQualification,
    'Reference and supplied-response replay preserve live policy, evidence, proposals, actions, feedback and baselines');

  await click('[data-action="qualification-provider"]');
  assert(one('#modal-body').textContent.includes('No live evidence or expected answers') && one('#modal-body').textContent.includes('300 seconds'),
    'Provider evaluation review explains case disclosure, bounded duration and absent enforcement');
  submit('#qualification-provider-form');
  await waitFor(async () => { const q=await api('/qualification'); return q.run?.kind==='provider' && q.run.status==='completed'; }, 'Isolated protocol-fixture qualification completes', 30000);
  await click('#refresh');
  await waitFor(() => factValue('Method') === 'provider' && !document.querySelector('[data-action="qualification-cancel"]'), 'Provider report refresh');
  const measured = (await api('/qualification')).run;
  assert(qualificationMockRequests === measured.total_cases && qualificationContexts.every(c=>c.reference===measured.started_at && !c.labels_sent) &&
    measured.report.metrics.false_negatives_abstained === 1 && !measured.report.all_labeled_cases_passed,
    'Independent isolated-worker requests omit answer labels and retain the protocol fixture’s deliberate actionable abstention as a failure');
  assert(factValue('Provider').includes('dom-mock') && !text().includes('These reference responses are fixtures'),
    'Measured provider observations are distinguished from the reference-check report');
  assert(defendedState(await api('/snapshot')) === beforeQualification,
    'Provider qualification consumes its request budget without adding live evidence, decisions or firewall actions');

  const changedProviderSnapshot = await api('/snapshot');
  const changedProviders = structuredClone(changedProviderSnapshot.providers);
  changedProviders[0].model += '-changed';
  await api('/providers', 'PUT', {expected_generation:changedProviderSnapshot.generation,providers:changedProviders});
  await click('#refresh');
  await waitFor(() => factValue('Current configuration').includes('Changed'), 'Changed provider binding display');
  assert(!(await api('/qualification')).run.matches_current_configuration && text().includes('earlier configuration'),
    'A real provider configuration change visibly invalidates the previous report binding');

  qualificationMockMode = 'hold';
  const requestsBeforeCancel = qualificationMockRequests;
  await click('[data-action="qualification-provider"]'); submit('#qualification-provider-form');
  await waitFor(() => qualificationPendingResponses.size === 1 && document.querySelector('[data-action="qualification-cancel"]'), 'One held isolated-provider request is running', 15000);
  assert(one('[data-action="qualification-provider"]').disabled && one('[data-action="qualification-reference"]').disabled,
    'Active qualification disables overlapping provider and reference jobs in the UI');
  await click('[data-action="qualification-cancel"]');
  await waitFor(async () => (await api('/qualification')).run?.status === 'cancelled', 'Qualification cancellation completes');
  await waitFor(() => qualificationPendingResponses.size === 0 && qualificationAborted >= 1, 'Cancellation closes the held worker HTTP request');
  await click('#refresh');
  await waitFor(() => factValue('Cancelled cases') === '1' && !document.querySelector('[data-action="qualification-cancel"]'), 'Cancelled case shown separately');
  const cancelled = (await api('/qualification')).run;
  assert(cancelled.report.metrics.cancelled === 1 && cancelled.report.metrics.not_run === cancelled.total_cases-1 && !cancelled.report.complete &&
    !cancelled.report.all_labeled_cases_passed && qualificationMockRequests === requestsBeforeCancel+1,
    'Cancellation records the attempted case separately from unsent cases and sends no later requests');
  assert(defendedState(await api('/snapshot')) === beforeQualification && cancelled.report.live_actions_applied === 0,
    'Cancelling a real isolated-worker fixture request preserves all defended live state');
  qualificationMockMode = 'abstain';

  await nav('detection');
  const actualSensorHealth = (await api('/status')).telemetry.sensor;
  assert(factValue('Statistics','#sensor-health') === 'unavailable' && factValue('Loss observation','#sensor-health') === 'unknown' &&
    counterCells('Kernel capture drops').every(c=>c==='Not reported'),
    'A lab without a sensor source displays unavailable statistics and unknown counters instead of healthy zeroes');
  const statsAt = Math.floor(Date.now()/1000);
  sensorHealthFixture = {...actualSensorHealth,assessment:'unknown',file_present:true,source_epoch:1,
    last_reset_reason:'first_open',epoch_started_at:statsAt,last_poll_at:statsAt};
  await click('#refresh');
  await waitFor(() => factValue('Statistics','#sensor-health') === 'unknown', 'Unmeasured source UI fixture');
  assert(factValue('Loss observation','#sensor-health') === 'unknown' && counterCells('Capture packets').every(c=>c==='Not reported'),
    'An opened sensor source without valid samples remains explicitly unmeasured');
  sensorHealthFixture = {...sensorHealthFixture,assessment:'fresh',loss_observation:'none_in_window',
    last_stats_source_at:statsAt,last_stats_received_at:statsAt,source_age_seconds:0,receive_age_seconds:0,
    valid_samples_in_epoch:2,interval_seconds:10,totals:{capture_kernel_packets:1234,capture_kernel_drops:0},
    deltas:{capture_kernel_packets:12,capture_kernel_drops:0},last_reader_error:null,last_stats_problem:null};
  await click('#refresh');
  await waitFor(() => factValue('Statistics','#sensor-health') === 'fresh', 'Fresh statistics UI fixture');
  assert(counterCells('Capture packets').join('/') === '1234/12' && counterCells('NFQUEUE errors').every(c=>c==='Not reported') &&
    !one('#sensor-health').textContent.includes('Runtime restrictions verified'),
    'Fresh statistics show totals and interval deltas while unsupported counters and unverified authority remain unknown');
  sensorRuntimeFixture = {status:'running',hardening_verified:true,checked_at:statsAt-60,restart_count:2,
    authority:{queue_socket_owned:true,queue_depth:0,queue_kernel_dropped:2,queue_user_dropped:0,threads:5}};
  await click('#refresh');
  await waitFor(() => one('#sensor-health').textContent.includes('Runtime observation stale'), 'Stale authority UI fixture');
  assert(!one('#sensor-health').textContent.includes('Queue ownership'),
    'An old running-sensor observation cannot display verified queue ownership or restrictions');
  sensorRuntimeFixture.checked_at = Math.floor(Date.now()/1000);
  await click('#refresh');
  await waitFor(() => one('#sensor-health').textContent.includes('Runtime restrictions verified'), 'Fresh authority UI fixture');
  assert(factValue('Queue ownership','#sensor-health') === 'Verified' && factValue('Sensor restarts','#sensor-health') === '2',
    'Fresh explicit runtime fixtures expose queue ownership and restart history without changing the lab appliance');
  sensorHealthFixture = {...sensorHealthFixture,assessment:'degraded',loss_observation:'detected',
    totals:{capture_kernel_packets:1500,capture_kernel_drops:5},deltas:{capture_kernel_packets:266,capture_kernel_drops:3},
    last_stats_problem:`Explicit loss-presentation fixture ${xss}`};
  await click('#refresh');
  await waitFor(() => factValue('Statistics','#sensor-health') === 'degraded', 'Detected loss UI fixture');
  assert(factValue('Loss observation','#sensor-health') === 'detected' && counterCells('Kernel capture drops').join('/') === '5/3' &&
    text().includes(xss) && noInjectedMarkup(),
    'Detected loss retains separate cumulative and interval counters and safely escapes problem text');
  sensorHealthFixture = {...sensorHealthFixture,assessment:'stale',loss_observation:'historical',
    last_stats_source_at:statsAt-120,last_stats_received_at:statsAt-120,source_age_seconds:120,receive_age_seconds:120,
    deltas:{},last_stats_problem:null};
  await click('#refresh');
  await waitFor(() => factValue('Statistics','#sensor-health') === 'stale', 'Stale statistics UI fixture');
  assert(counterCells('Kernel capture drops').join('/') === '5/Not reported' && factValue('Statistics age','#sensor-health') === '120 seconds',
    'Stale statistics retain historical totals without inventing a current loss interval');
  sensorHealthFixture = null; sensorRuntimeFixture = null; await click('#refresh');
  await waitFor(() => factValue('Statistics','#sensor-health') === 'unavailable', 'Actual lab sensor state restored');

  await nav('detection');
  assert(text().includes('Detection rules') && text().includes('Lab mode') && !text().includes('Sensor reports the selected ruleset'), 'Detection workspace distinguishes stored rules from live sensor enforcement');
  const markerRule = sid => `alert http any any -> any any (msg:"AEGIS harmless DOM rule"; content:"AEGIS_DOM_MARKER"; classtype:policy-violation; sid:${sid}; rev:1;)\n`;
  const ruleLabel = '<img src=x onerror="window.__aegis_xss=1">';
  await click('[data-action="rule-upload"]');fill('#detection-stage-form [name="label"]',ruleLabel);
  fill('#detection-stage-form [name="rules"]',markerRule(4000001)+markerRule(4000002));
  fill('#detection-stage-form [name="disabled_sids"]','4000002');submit('#detection-stage-form');
  await waitFor(()=>!one('#modal').open&&document.querySelector('[data-action="rule-activate"]'),'Detection candidate validated');
  const firstRules=await api('/detection');
  assert(firstRules.active_id===null&&firstRules.candidate_id&&firstRules.versions[0].enabled_rules===1,'Staging validates selected SIDs without installing the candidate');
  assert(text().includes(ruleLabel)&&noInjectedMarkup(),'Detection labels render as escaped text');
  await click('[data-action="rule-activate"]');
  await waitFor(()=>!document.querySelector('[data-action="rule-activate"]')&&text().includes('Rules installed'),'Rules activate in lab');
  assert(fs.readFileSync(path.join(work,'sensor/local.rules'),'utf8').includes('sid:4000001;')&&!fs.readFileSync(path.join(work,'sensor/local.rules'),'utf8').includes('sid:4000002;'),'Activation writes only enabled signatures into isolated lab state');
  assert((await api('/detection')).running_current_rules===false,'Lab activation never claims real packet inspection');
  await click('[data-action="rule-upload"]');fill('#detection-stage-form [name="label"]','Second version');fill('#detection-stage-form [name="rules"]',markerRule(4000003)+'# Explicit backup chunk-boundary fixture '+ 'x'.repeat(150000)+'\n');submit('#detection-stage-form');
  await waitFor(()=>!one('#modal').open&&document.querySelector('[data-action="rule-activate"]'),'Second detection candidate');await click('[data-action="rule-activate"]');
  await waitFor(()=>!document.querySelector('[data-action="rule-activate"]')&&document.querySelector('[data-action="rule-rollback"]'),'Previous rules retained');await click('[data-action="rule-rollback"]');
  await waitFor(()=>fs.readFileSync(path.join(work,'sensor/local.rules'),'utf8').includes('sid:4000001;'),'Rule rollback completes');
  const rolledBackRules=await api('/detection');
  assert(rolledBackRules.active_id===firstRules.candidate_id,'Rollback restores the exact earlier managed ruleset');
  await waitFor(()=>[...document.querySelectorAll('.detection-stats .stat')].find(stat=>stat.querySelector('span')?.textContent==='Rules revision')?.querySelector('strong')?.textContent===String(rolledBackRules.revision),'Detection refresh reaches the rolled-back revision');
  await click('[data-action="rule-source"]');fill('#detection-source-form [name="id"]','reviewed-site');fill('#detection-source-form [name="label"]','Reviewed site');fill('#detection-source-form [name="url"]','https://rules.example.org/site.rules');submit('#detection-source-form');
  await waitFor(()=>!one('#modal').open&&text().includes('Reviewed site'),'Trusted source saved');
  assert((await api('/detection')).sources.some(s=>s.id==='reviewed-site'&&s.enabled&&!s.allow_private),'Source editor preserves HTTPS and explicit private-network consent');
  await click('[data-action="rule-source-toggle"][data-id="reviewed-site"]');
  await waitFor(()=>document.querySelector('[data-action="rule-fetch"][data-id="reviewed-site"]').disabled,'Source disabled');
  assert(!(await api('/detection')).sources.find(s=>s.id==='reviewed-site').enabled,'Disabled trusted sources cannot be fetched through the UI');

  await nav('updates');
  assert(text().includes('Updates & recovery') && (await api('/updates')).mode === 'lab' &&
    text().includes('No usable update trust store') && text().includes('Lab mode has no appliance boot-health monitor'),
    'Update workspace identifies simulated lab storage, missing trust, and absent live health monitoring');
  updateFixture = {
    pending: {id: 'explicit-dom-candidate', phase: 'armed', target: 'b', manifest: {release: {version: 'explicit DOM fixture', sequence: 2}}},
    running_slot: 'a',
    operation_result: {ran: true, success: false, checked_at: Math.floor(Date.now()/1000), error: `Explicit restart failure fixture ${xss}`},
    health: {healthy: true, checked_at: Math.floor(Date.now()/1000)-60, checks: {management: true, firewall: true, networking: true, state: true, services: true}},
  };
  await click('#refresh');
  await waitFor(() => text().includes('Explicit restart failure fixture'), 'Asynchronous restart failure is visible');
  assert(text().includes('Stale') && noInjectedMarkup(), 'Stale health cannot display as healthy and operation errors are escaped');
  await click('[data-action="update-cancel"]');
  assert(one('#modal-body').textContent.includes('cancel a restart that has not yet begun') && document.querySelector('[data-modal-action="update-cancel"]'),
    'An armed candidate exposes a concrete cancellation review after restart failure');
  await click('#close-modal');
  updateFixture.pending.phase = 'booted'; updateFixture.running_slot = 'b'; await click('#refresh');
  await waitFor(() => text().includes('Review rollback & restart'), 'Booted recovery action appears');
  await click('[data-action="update-cancel"]');
  assert(one('#modal-body').textContent.includes('previous confirmed image and restart'), 'Cancelling a booted trial explains the required rollback and restart');
  await click('#close-modal'); updateFixture = null; await click('#refresh');
  await waitFor(() => !text().includes('explicit DOM fixture'), 'Actual update state restored');
  const policyBeforeRestore = (await api('/snapshot')).policy;
  capturedDownload = null;
  await click('[data-action="backup-export"]');
  const backupPassphrase = 'dom-backup-encryption-passphrase-123';
  fill('#backup-export-form [name="passphrase"]', backupPassphrase);
  fill('#backup-export-form [name="confirm_passphrase"]', backupPassphrase);
  submit('#backup-export-form');
  await waitFor(() => capturedDownload?.filename && !one('#modal').open,
    'Encrypted backup downloads through bounded chunks', 30000);
  const downloadedBytes = Buffer.from(await capturedDownload.blob.arrayBuffer());
  assert(capturedDownload.filename.endsWith('.aegisbak') && downloadedBytes.length > 262144 &&
    !downloadedBytes.includes(Buffer.from(backupPassphrase)) &&
    !downloadedBytes.includes(Buffer.from(passwordHash)),
    'Export downloads multiple bounded encrypted chunks without exposing the passphrase or stored credential');
  assert(!document.querySelector('#backup-export-form [name="passphrase"]')?.value,
    'Successful export clears the passphrase input');
  await click('[data-action="backup-import"]');
  const backupFile = new window.File([capturedDownload.blob], 'dom-encrypted.aegisbak',
    {type: 'application/octet-stream'});
  const fileInput = one('#backup-import-form [name="file"]');
  Object.defineProperty(fileInput, 'files', {value: [backupFile], configurable: true});
  fill('#backup-import-form [name="passphrase"]', backupPassphrase);
  // The FileList is a DOM fixture. Actual file bytes still traverse the real
  // upload, decrypt/authenticate, inspect, stage, and cancel API operations.
  one('#backup-import-form').dispatchEvent(new window.Event('submit', {bubbles: true, cancelable: true}));
  await waitFor(() => document.querySelector('[data-modal-action="backup-stage"]'),
    'Backup content review appears after authentication', 30000);
  assert(one('#modal-body').textContent.includes('Administrator credential') &&
    one('#modal-body').textContent.includes('Detection rules') &&
    one('#modal-body').textContent.includes('Restoring can change the administrator password') &&
    !(await api('/updates')).restore.pending,
    'Inspection shows credential/network consequences without staging a restore');
  await click('[data-modal-action="backup-stage"]');
  await waitFor(() => !one('#modal').open && document.querySelector('[data-action="backup-cancel"]'),
    'Reviewed backup stages without restarting', 30000);
  const restored = (await api('/updates')).restore;
  assert(restored.pending && restored.phase === 'staged' && restored.summary.includes_administrator_credential &&
    restored.summary.includes_detection_rules &&
    JSON.stringify((await api('/snapshot')).policy) === JSON.stringify(policyBeforeRestore),
    'Staged restore preserves the running policy until a separate commit');
  await click('[data-action="backup-cancel"]');
  await waitFor(() => !document.querySelector('[data-action="backup-cancel"]'), 'Staged restore discarded');
  assert(!(await api('/updates')).restore.pending && window.localStorage.length === 0 &&
    window.sessionStorage.length === 0, 'Restore cancellation clears the candidate without persisting browser secrets');

  const pages = ['overview', 'firewall', 'network', 'defense', 'detection', 'qualification', 'evidence', 'learning', 'providers', 'audit', 'updates', 'settings'];
  for (const page of pages) {
    await nav(page);
    if (page === 'audit') await waitFor(() => !one('#audit-content').textContent.includes('Loading audit records'), 'Audit records loaded');
    assert(document.querySelectorAll('#workspace h1').length === 1 && noInjectedMarkup(), `${page} workspace renders a single heading and safe content`);
  }
  await nav('firewall');
  for (const tab of ['rules', 'nat', 'raw', 'mangle', 'service_ports', 'address_lists']) {
    await click(`[data-action="tab"][data-id="${tab}"]`);
    assert(document.querySelector(`[data-action="tab"][data-id="${tab}"]`).classList.contains('active'), `${tab} firewall tab renders`);
  }
  await nav('overview'); await click('[data-action="freeze"]');
  await waitFor(() => text().includes('Resume AI actions'), 'AI freeze reflected');
  assert((await api('/snapshot')).frozen, 'Freeze control persists the autonomous-action freeze');
  await click('[data-action="freeze"]');
  await waitFor(() => text().includes('Freeze AI actions'), 'AI resume reflected');
  assert(!(await api('/snapshot')).frozen, 'Resume control removes the autonomous-action freeze');
  holdStatusResponse=true; await click('#refresh');
  await waitFor(()=>releaseStatusResponse,'Delay a real in-flight refresh response');
  await click('#logout');
  releaseStatusResponse();
  await delay(30);
  assert(one('#workspace').textContent==='' && one('#modal-body').textContent==='' && one('#host-label').textContent==='aegis','Logout clears protected DOM content and a stale refresh cannot repopulate it');
  const requestCountAfterLock = requestCount;
  for (const callback of intervals) callback();
  assert(one('#app').hidden && !one('#login').hidden && one('#password').value === '', 'Lock hides console and clears credential input');
  assert(requestCount === requestCountAfterLock, 'Automatic authenticated refresh stops after lock');
  assert(errors.length === 0, 'DOM runtime completed without JavaScript errors');
  report();
  console.log(JSON.stringify({passed: results.length, failed: 0, report: '.validation/dom-results.json', limitations}, null, 2));
})().catch(error => {
  report(error.stack);
  console.error(error.stack);
  console.error(serviceLog.slice(-3000));
  process.exitCode = 1;
}).finally(async () => {
  if (dom) dom.window.close();
  if (service && service.exitCode === null) {
    service.kill('SIGTERM');
    await Promise.race([new Promise(resolve => service.once('exit', resolve)), delay(2000)]);
    if (service.exitCode === null) service.kill('SIGKILL');
  }
  if (mock) { mock.closeAllConnections(); await new Promise(resolve => mock.close(resolve)); }
  fs.rmSync(work, {recursive: true, force: true});
});
