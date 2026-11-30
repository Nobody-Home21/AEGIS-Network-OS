#!/usr/bin/env node
'use strict';

// Real HTTP/1.1 and HTTP/2 requests against an isolated HTTPS lab controller.
// This is a browser-protocol regression, not a rendered-browser/DOM test.
// The fixed public TLS fixtures are test-only. No TLS verification is disabled.
// Usage: node tests/http-origin-regression.cjs --binary bin/aegis --report result.json
// Guest: --endpoint https://aegis.local:8443 --connect-host 127.0.0.1
//        --connect-port PORT --ca guest-public.pem --credentials-file private.json --report result.json
// Endpoint mode is for an explicitly supplied isolated guest in Observe mode;
// it temporarily changes the freeze setting, verifies rejection, and restores it.
// A baseline with the defect intentionally exits nonzero and retains its failures.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http2 = require('node:http2');
const https = require('node:https');
const nodeTls = require('node:tls');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const {spawn, execFileSync} = require('node:child_process');

const root = path.resolve(__dirname, '..');
const options = {};
const paths = new Set(['--binary', '--report', '--ca', '--credentials-file']);
for (let i = 2; i < process.argv.length; i += 2) {
  const name = process.argv[i];
  if (![...paths, '--endpoint', '--connect-host', '--connect-port'].includes(name) || !process.argv[i + 1] || options[name])
    throw new Error('Invalid or duplicated option');
  options[name] = paths.has(name) ? path.resolve(process.argv[i + 1]) : process.argv[i + 1];
}
const external = options['--endpoint'] !== undefined;
if (!options['--report'] || external === Boolean(options['--binary']))
  throw new Error('Provide --report and exactly one of --binary or --endpoint');
if (external && (!options['--ca'] || !options['--credentials-file'] || !options['--connect-port']))
  throw new Error('Endpoint mode requires --ca, --credentials-file and --connect-port');
if (!external && ['--ca', '--credentials-file', '--connect-host', '--connect-port'].some(k => options[k]))
  throw new Error('Connection options are only valid in endpoint mode');
const endpoint = external ? new URL(options['--endpoint']) : null;
if (endpoint && (endpoint.protocol !== 'https:' || endpoint.username || endpoint.password || endpoint.pathname !== '/' || endpoint.search || endpoint.hash || net.isIP(endpoint.hostname)))
  throw new Error('Endpoint must be an HTTPS origin with a certificate DNS name, such as aegis.local');
const connectHost = options['--connect-host'] || '127.0.0.1';
if (!['127.0.0.1', '::1'].includes(connectHost)) throw new Error('Guest transport must use an explicit loopback port forward');
if (external && (!/^\d+$/.test(options['--connect-port']) || +options['--connect-port'] < 1 || +options['--connect-port'] > 65535))
  throw new Error('Connect port must be between 1 and 65535');
const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const binary = options['--binary'];
const caPath = options['--ca'] || path.join(__dirname, 'ai_test_ca.pem');
const certPath = path.join(__dirname, 'ai_test_server.pem');
const keyPath = path.join(__dirname, 'ai_test_server.key');
const ca = fs.readFileSync(caPath);
const privateValues = [];
const credentials = external ? JSON.parse(fs.readFileSync(options['--credentials-file'], 'utf8')) : {username: 'admin', password: 'aegis'};
if (!credentials || Object.keys(credentials).sort().join(',') !== 'password,username'
    || typeof credentials.username !== 'string' || typeof credentials.password !== 'string'
    || !credentials.username || !credentials.password || credentials.username.length > 128 || credentials.password.length > 1024)
  throw new Error('Credentials file must contain bounded username and password strings');
privateValues.push(credentials.password);
const clean = text => {
  let value = String(text);
  for (const secret of privateValues) if (secret) value = value.split(secret).join('[REDACTED]');
  return value.replace(/Bearer\s+[^\s"']+/gi, 'Bearer [REDACTED]')
    .replace(/\b[a-f0-9]{16,128}\b/gi, '[REDACTED]').slice(0, 1000);
};
const report = {
  schema_version: 1,
  suite: 'AEGIS management HTTP origin protocol regression',
  scope: external ? 'Actual TLS HTTP/1.1 and HTTP/2 against an explicitly supplied isolated appliance; temporary authenticated freeze changes only, no rendered-browser claim.' : 'Actual TLS HTTP/1.1 and HTTP/2 against an isolated lab server; no host firewall enforcement and no rendered-browser claim.',
  target_kind: external ? 'isolated_appliance_endpoint' : 'spawned_lab_controller',
  binary: binary ? {file: path.basename(binary), bytes: fs.statSync(binary).size, sha256: sha256(fs.readFileSync(binary))} : null,
  harness_sha256: sha256(fs.readFileSync(__filename)),
  node_version: process.version,
  tls: {verification_enabled: true, hostname: endpoint?.hostname || 'localhost', trust_anchor_sha256: sha256(ca), fixture_leaf_sha256: external ? null : sha256(fs.readFileSync(certPath)), test_only_certificate: !external},
  checks: [],
  negotiated_protocols: {},
  http2_browser_request_sends_host_header: false,
  credentials_retained: false,
  live_enforcement: external,
  completed: false,
  failure: null,
};

function check(name, protocol, ok, observations = {}) {
  report.checks.push({name, protocol, result: ok ? 'PASS' : 'FAIL', ...observations});
  console.log(`${ok ? 'PASS' : 'FAIL'} ${protocol}: ${name}`);
}

async function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {const port = server.address().port; server.close(error => error ? reject(error) : resolve(port));});
  });
}

async function main() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-origin-regression-'));
  let child, session, stderr = '';
  const port = external ? +options['--connect-port'] : await freePort();
  const hostName = endpoint?.hostname || 'localhost';
  const wirePort = external ? +(endpoint.port || 443) : port;
  const authority = endpoint?.host || `${hostName}:${wirePort}`;
  const origin = endpoint?.origin || `https://${authority}`;
  const tls = {ca, servername: hostName, rejectUnauthorized: true};
  const requestTimeout = external ? 20000 : 5000;
  report.request_timeout_ms = requestTimeout;
  report.tls.wire_authority = authority;
  let controlToken, initialFrozen, mutationAllowed = false;

  function request(protocol, method, route, settings = {}) {
    const payload = settings.body === undefined ? '' : JSON.stringify(settings.body);
    const headers = {...settings.headers};
    if (settings.origin !== undefined) headers.origin = settings.origin;
    if (settings.fetchSite !== undefined) headers['sec-fetch-site'] = settings.fetchSite;
    if (settings.token) headers.authorization = `Bearer ${settings.token}`;
    if (payload) {headers['content-type'] = 'application/json'; headers['content-length'] = Buffer.byteLength(payload);}
    return new Promise((resolve, reject) => {
      let response, data = [], size = 0, status, receivedHeaders;
      let timeout;
      const done = () => {
        clearTimeout(timeout);
        let value;
        try {value = JSON.parse(Buffer.concat(data).toString('utf8'));} catch {value = null;}
        resolve({status, headers: receivedHeaders || {}, value});
      };
      const fail = error => {clearTimeout(timeout); reject(error);};
      const receive = chunk => {
        size += chunk.length;
        if (size > 2 * 1024 * 1024) {response.destroy(); fail(new Error('Response exceeded test bound')); return;}
        data.push(chunk);
      };
      if (protocol === 'h2') {
        const outgoing = {':method': method, ':path': route, ':scheme': settings.scheme || 'https', ':authority': settings.authority || authority, ...headers};
        if (settings.host !== undefined) outgoing.host = settings.host;
        response = session.request(outgoing, {endStream: false});
        response.once('response', h => {status = h[':status']; receivedHeaders = h;});
        response.on('data', receive); response.once('end', done); response.once('error', fail);
      } else {
        response = https.request({hostname: connectHost, port, ...tls, method, path: route,
          headers: {host: settings.host || authority, ...headers}, agent: false}, incoming => {
          status = incoming.statusCode; receivedHeaders = incoming.headers;
          report.negotiated_protocols.http1 = incoming.httpVersion;
          incoming.on('data', receive); incoming.once('end', done); incoming.once('error', fail);
        });
        response.once('error', fail);
      }
      timeout = setTimeout(() => {response.destroy(); fail(new Error('Request deadline exceeded'));}, requestTimeout);
      response.end(payload);
    });
  }

  function recordResponse(name, protocol, response, expected, extra = true, observations = {}) {
    const codeMatches = expected.includes(response.status);
    const noCors = response.headers['access-control-allow-origin'] === undefined
      && response.headers['access-control-allow-credentials'] === undefined;
    check(name, protocol, codeMatches && extra && noCors,
      {expected_statuses: expected, observed_status: response.status, cors_allow_headers_absent: noCors,
        ...observations, ...(response.value?.error ? {error: clean(response.value.error)} : {})});
  }

  async function controlStatus() {
    const response = await request('http1', 'GET', '/api/status', {token: controlToken});
    assert.equal(response.status, 200, 'private test observation must authenticate');
    assert.equal(response.value.live_enforcement, external, 'the observed execution mode must match the chosen isolated target');
    return response.value;
  }

  async function resetFrozen() {
    const response = await request('http1', 'POST', '/api/autonomy/freeze', {token: controlToken, body: {frozen: false}});
    assert.equal(response.status, 200, 'test fixture reset must succeed without host enforcement');
  }

  try {
    if (!external) {
      execFileSync(binary, ['init', '--state-dir', directory], {stdio: 'ignore', timeout: 10000});
      controlToken = fs.readFileSync(path.join(directory, 'token'), 'utf8').trim();
      privateValues.push(controlToken);
      child = spawn(binary, ['serve', '--state-dir', directory, '--listen', `127.0.0.1:${port}`,
        '--tls-cert', certPath, '--tls-key', keyPath], {stdio: ['ignore', 'ignore', 'pipe']});
      child.stderr.on('data', b => {stderr = (stderr + b.toString()).slice(-8192);});
    }
    let health;
    const until = Date.now() + 15000;
    while (Date.now() < until) {
      if (child && child.exitCode !== null) throw new Error('Test server exited before readiness');
      try {health = await request('http1', 'GET', '/healthz'); if (health.status === 200) break;} catch {}
      await new Promise(r => setTimeout(r, 100));
    }
    assert.equal(health?.status, 200, 'verified HTTPS server must become ready');
    report.server_version = health.value.version;
    if (external) {
      const observer = await request('http1', 'POST', '/api/auth/login', {body: credentials});
      assert.equal(observer.status, 200, 'private observation session must authenticate');
      controlToken = observer.value.token;
      privateValues.push(controlToken);
    }
    const initial = await controlStatus();
    assert.equal(initial.autonomy_mode, 'observe', 'qualification requires an isolated target in Observe mode');
    assert.equal(initial.active_actions, 0, 'qualification requires no active containment actions');
    assert.equal(initial.pending_policy, null, 'qualification requires no pending policy change');
    initialFrozen = initial.frozen;
    mutationAllowed = true;
    await resetFrozen();
    session = http2.connect(origin, {createConnection: () => nodeTls.connect({host: connectHost, port, ...tls, ALPNProtocols: ['h2']})});
    session.on('error', () => {});
    await new Promise((resolve, reject) => {session.once('connect', resolve); session.once('error', reject);
      const timeout = setTimeout(() => reject(new Error('HTTP/2 connection deadline exceeded')), 5000); timeout.unref();
      session.once('connect', () => clearTimeout(timeout)); session.once('error', () => clearTimeout(timeout));});
    report.negotiated_protocols.http2 = session.alpnProtocol;
    check('TLS negotiated actual HTTP/2', 'h2', session.alpnProtocol === 'h2');
    check('TLS connection verifies the fixture CA and hostname', 'tls', session.socket.authorized === true);

    for (const protocol of ['http1', 'h2']) {
      const login = await request(protocol, 'POST', '/api/auth/login', {origin, fetchSite: 'same-origin', body: credentials});
      const issuedToken = typeof login.value?.token === 'string' && /^[a-f0-9]{64}$/.test(login.value.token);
      recordResponse('Browser-shaped login issues a session', protocol, login, [200], issuedToken, {session_issued: issuedToken});
      let token = issuedToken ? login.value.token : null;
      // A successful programmatic login supplies independent credentials after a
      // failed baseline browser login. It never changes that failed verdict.
      if (!token) {
        const seeded = await request('http1', 'POST', '/api/auth/login', {body: credentials});
        assert.equal(seeded.status, 200, 'independent test session must be available');
        token = seeded.value.token;
      }
      privateValues.push(token);
      const authenticated = {origin, fetchSite: 'same-origin', token};
      let response = await request(protocol, 'GET', '/api/status', authenticated);
      recordResponse('Same-origin authenticated status is available', protocol, response, [200], response.value?.live_enforcement === external);
      response = await request(protocol, 'POST', '/api/autonomy/freeze', {...authenticated, body: {frozen: true}});
      const changed = await controlStatus();
      recordResponse('Same-origin authenticated mutation reaches the controller', protocol, response, [200], changed.frozen === true, {observed_frozen: changed.frozen});
      await resetFrozen();
      response = await request(protocol, 'GET', '/api/status', {origin, fetchSite: 'same-origin'});
      recordResponse('Origin acceptance does not replace authentication', protocol, response, [401]);
      response = await request(protocol, 'GET', '/api/status', {token});
      recordResponse('Non-browser authenticated API access remains available', protocol, response, [200]);

      const positive = [
        ['DNS host case is compared canonically', {origin: `https://${hostName.toUpperCase()}:${wirePort}`}],
        ['Request host case is compared canonically', protocol === 'h2' ? {authority: `${hostName.toUpperCase()}:${wirePort}`} : {host: `${hostName.toUpperCase()}:${wirePort}`}],
        ['Explicit HTTPS default port equals an omitted default port', protocol === 'h2' ? {authority: `${hostName}:443`, origin: `https://${hostName}`} : {host: `${hostName}:443`, origin: `https://${hostName}`}],
        ['Omitted request default port equals explicit origin default port', protocol === 'h2' ? {authority: hostName, origin: `https://${hostName}:443`} : {host: hostName, origin: `https://${hostName}:443`}],
      ];
      if (protocol === 'h2') positive.push(['Matching optional Host and :authority are accepted', {host: authority}]);
      for (const [name, settings] of positive) {
        response = await request(protocol, 'GET', '/api/status', {...authenticated, ...settings});
        recordResponse(name, protocol, response, [200]);
      }

      const negatives = [
        ['Different origin host is rejected', {origin: `https://attacker.example:${wirePort}`}],
        ['Different origin port is rejected', {origin: `https://${hostName}:${wirePort === 65535 ? wirePort - 1 : wirePort + 1}`}],
        ['HTTP origin cannot address an HTTPS listener', {origin: `http://${authority}`}],
        ['Opaque null origin is rejected', {origin: 'null'}],
        ['Origin URL with a path is rejected', {origin: origin + '/login'}],
        ['Origin URL with user information is rejected', {origin: `https://user@${authority}`}],
        ['Space-separated origin list is rejected', {origin: origin + ' https://attacker.example'}],
        ['Comma-separated origin list is rejected', {origin: origin + ', https://attacker.example'}],
        ['Duplicate Origin fields are rejected', {origin: [origin, origin]}],
        ['Cross-site fetch metadata is rejected', {fetchSite: 'cross-site'}],
        ['Same-site cross-origin fetch metadata is rejected', {fetchSite: 'same-site'}],
        ['Cross-site request without Origin is rejected', {origin: undefined, fetchSite: 'cross-site'}],
        ['Same-site request without Origin is rejected', {origin: undefined, fetchSite: 'same-site'}],
        ['Forwarded headers cannot authorize a foreign origin', {origin: 'https://attacker.example', headers: {forwarded: 'host=attacker.example;proto=https', 'x-forwarded-host': 'attacker.example', 'x-forwarded-proto': 'https'}}],
      ];
      if (protocol === 'h2') {
        negatives.push(['Conflicting Host and :authority are rejected', {host: 'attacker.example', origin: 'https://attacker.example'}]);
        negatives.push(['Forged HTTP/2 :scheme cannot override the TLS listener', {scheme: 'http', origin: `http://${authority}`}]);
      }
      for (const [name, settings] of negatives) {
        const before = await controlStatus();
        response = await request(protocol, 'POST', '/api/autonomy/freeze', {...authenticated, ...settings, body: {frozen: true}});
        const after = await controlStatus();
        const unchanged = before.generation === after.generation && before.frozen === after.frozen;
        recordResponse(name, protocol, response, [400, 403], unchanged, {generation_and_frozen_unchanged: unchanged});
        if (!unchanged) await resetFrozen();
      }
      response = await request(protocol, 'POST', '/api/auth/login', {origin: 'https://attacker.example', fetchSite: 'cross-site', body: credentials});
      recordResponse('Cross-origin credentials cannot create a browser session', protocol, response, [403], response.value?.token === undefined);
      response = await request(protocol, 'POST', '/api/auth/logout', {...authenticated, body: {}});
      recordResponse('Same-origin logout succeeds', protocol, response, [200]);
      response = await request(protocol, 'GET', '/api/status', {token});
      recordResponse('Logout revokes the issued session', protocol, response, [401]);
    }
    report.completed = true;
  } catch (error) {
    report.failure = clean(error.message);
  } finally {
    if (mutationAllowed) {
      try {
        const restored = await request('http1', 'POST', '/api/autonomy/freeze', {token: controlToken, body: {frozen: initialFrozen}});
        assert.equal(restored.status, 200);
        const after = await controlStatus();
        assert.equal(after.frozen, initialFrozen);
        report.initial_freeze_restored = true;
      } catch (error) {report.initial_freeze_restored = false; report.failure = clean('Initial freeze restoration failed: ' + error.message);}
    }
    if (external && controlToken) {
      try {
        const loggedOut = await request('http1', 'POST', '/api/auth/logout', {token: controlToken, body: {}});
        assert.equal(loggedOut.status, 200);
        report.observation_session_closed = true;
      } catch (error) {report.observation_session_closed = false; report.failure = clean('Observation logout failed: ' + error.message);}
    }
    if (session) session.destroy();
    if (child) {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGINT');
      await new Promise(resolve => {
        if (child.exitCode !== null || child.signalCode !== null) return resolve();
        const timer = setTimeout(() => child.kill('SIGKILL'), 6000); timer.unref();
        child.once('exit', () => {clearTimeout(timer); resolve();});
      });
      report.server_exit = {code: child.exitCode, signal: child.signalCode, requested_stop: true};
    }
    report.harness_sha256_after = sha256(fs.readFileSync(__filename));
    report.binary_sha256_after = binary ? sha256(fs.readFileSync(binary)) : null;
    report.trust_anchor_sha256_after = sha256(fs.readFileSync(caPath));
    if ((binary && report.binary_sha256_after !== report.binary.sha256)
        || report.harness_sha256_after !== report.harness_sha256 || report.trust_anchor_sha256_after !== report.tls.trust_anchor_sha256)
      report.failure = 'An immutable validation input changed during the run';
    if (report.failure && stderr) report.server_stderr_tail = clean(stderr);
    report.passed = report.checks.filter(c => c.result === 'PASS').length;
    report.failed = report.checks.filter(c => c.result === 'FAIL').length;
    report.total = report.checks.length;
    report.success = report.completed && report.failure === null && report.failed === 0;
    fs.rmSync(directory, {recursive: true, force: true});
    fs.mkdirSync(path.dirname(options['--report']), {recursive: true});
    fs.writeFileSync(options['--report'], JSON.stringify(report, null, 2) + '\n');
    console.log(JSON.stringify({completed: report.completed, passed: report.passed, failed: report.failed, failure: report.failure}));
    if (!report.success) process.exitCode = 1;
  }
}
main().catch(error => {console.error(clean(error.message)); process.exitCode = 1;});
