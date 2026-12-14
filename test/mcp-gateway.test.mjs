import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import http from 'node:http';
import { once } from 'node:events';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const moduleUrl = new URL('../mcp-gateway.mjs', import.meta.url);
const childEnv = process.platform === 'win32' ? { SystemRoot: process.env.SystemRoot } : {};
const host = '127.0.0.1';
const issuer = 'https://fleet.asrielchase.online';
const resource = `${issuer}/fleet-mcp/mcp`;
const redirectUri = 'https://connector.example/callback?source=duet';
const key = () => `fbk_${randomBytes(32).toString('base64url')}`;
const [goodKey, badKey, otherKey] = [key(), key(), key()];
const verifier = randomBytes(32).toString('base64url');
const challenge = createHash('sha256').update(verifier).digest('base64url');
const state = `"><script>demo & 'state'</script>`;
const subject = 'Demo private subject marker';
const body = 'Demo private body marker';
const slowSubject = 'Demo delayed write marker';
const id = '001800000000000-abcdef12';
const seen = [];
let goodLane = 'joric-duet';
let base;
let child;
let closed;
let stdout = '';
let stderr = '';
let requests = 0;
let checks = 0;

function pass(description) {
  console.log(`ok ${++checks} - ${description}`);
}

const bus = http.createServer(async (req, res) => {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const [path, query] = req.url.split('?');
  const action = path.split('/').at(-1);
  const bearer = req.headers.authorization;
  const payload = chunks.length ? JSON.parse(Buffer.concat(chunks)) : undefined;
  seen.push({ path, query, method: req.method, bearer, payload, ip: req.headers['x-real-ip'] });
  const lane = bearer === `Bearer ${goodKey}` ? goodLane : bearer === `Bearer ${otherKey}` ? 'main-a' : null;
  let status = 200;
  let data = { ok: true };
  if (!lane) { status = 401; data = { ok: false, error: 'unauthorized' }; }
  else if (action === 'whoami') data.lane = lane;
  else if (action === 'send') {
    if (payload.subject === slowSubject) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.write('{"ok":true,');
      return;
    }
    if (payload.to === 'locked-lane') {
      status = 403;
      data = { ok: false, error: 'recipient not reachable from this lane' };
    } else if (payload.body === goodKey) {
      status = 422;
      data = { ok: false, error: 'refused: looks like a secret (fleet-key). Never put keys, passwords or tokens on the bus.' };
    } else data.ids = [id];
  }
  else if (action === 'read') {
    status = 404;
    data = { ok: false, error: 'not found', detail: `${goodKey} ${subject} ${body}` };
  } else if (action === 'poll') {
    status = 503;
    data = { ok: false, error: `${goodKey} ${subject} ${body}` };
  }
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(data));
});

function serveScript(length, fill = 42) {
  return `import { serve } from ${JSON.stringify(moduleUrl.href)}; await serve(Buffer.alloc(${length}, ${fill}), 0);`;
}

async function startGateway(ttl = 60, fill = 42) {
  const script = serveScript(32, fill);
  child = spawn(process.execPath, ['--input-type=module', '--eval', script], {
    env: {
      ...childEnv, FLEET_BUS_UPSTREAM: `http://${host}:${bus.address().port}`,
      FLEET_MCP_LANES: 'joric-duet', FLEET_MCP_ACCESS_TTL_S: String(ttl),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  closed = once(child, 'close');
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  base = await new Promise((resolve, reject) => {
    let startup = '';
    const timer = setTimeout(() => reject(new Error('gateway startup timed out')), 5000);
    closed.then(([code]) => {
      clearTimeout(timer);
      reject(new Error(`gateway exited before listening (exit ${code})`));
    }, reject);
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
      startup += chunk;
      const port = /fleet-mcp listening on 127\.0\.0\.1:(\d+)/.exec(startup)?.[1];
      if (!port) return;
      clearTimeout(timer);
      resolve(`http://${host}:${port}`);
    });
  });
}

async function stopGateway() {
  if (!child) return;
  child.kill();
  await closed;
  child = undefined;
}

function request(path, options = {}) {
  requests++;
  return fetch(base + path, { redirect: 'manual', signal: AbortSignal.timeout(10_000), ...options });
}

function post(path, data, headers = {}) {
  const form = data instanceof URLSearchParams;
  return request(path, { method: 'POST', body: form ? data : JSON.stringify(data), headers: {
    'Content-Type': form ? 'application/x-www-form-urlencoded' : 'application/json', ...headers,
  } });
}

async function expect(response, status) {
  const result = await response;
  assert.equal(result.status, status);
  assert.equal(result.headers.get('cache-control'), 'no-store');
  return result;
}

const register = (uri = redirectUri, extra = {}) => post('/fleet-mcp/register', {
  redirect_uris: [uri], token_endpoint_auth_method: 'none', ...extra,
});
const authorizeFields = (clientId) => ({
  client_id: clientId, redirect_uri: redirectUri, response_type: 'code', state, resource,
  code_challenge: challenge, code_challenge_method: 'S256',
});
const authorize = (clientId, laneKey, extra = {}, headers = {}) => post('/fleet-mcp/authorize',
  new URLSearchParams({ ...authorizeFields(clientId), lane_key: laneKey, ...extra }), headers);
const exchange = (clientId, code, extra = {}, headers = {}) => post('/fleet-mcp/token', new URLSearchParams({
  grant_type: 'authorization_code', client_id: clientId, code, redirect_uri: redirectUri,
  code_verifier: verifier, resource, ...extra,
}), headers);

function rpc(token, method, params, { modern = false, notification = false, headers = {} } = {}) {
  const version = modern ? '2026-07-28' : '2025-11-25';
  const metadata = modern ? {
    'Mcp-Method': method, ...(method === 'tools/call' && { 'Mcp-Name': params.name }),
  } : {};
  const args = modern ? { ...params, _meta: {
    'io.modelcontextprotocol/protocolVersion': version, 'io.modelcontextprotocol/clientCapabilities': {},
  } } : params;
  return post('/fleet-mcp/mcp', { jsonrpc: '2.0', ...(notification ? {} : { id: 1 }), method, params: args }, {
    Accept: 'application/json, text/event-stream', 'MCP-Protocol-Version': version,
    ...(token ? { Authorization: `Bearer ${token}` } : {}), ...metadata, ...headers,
  });
}

async function rpcResult(response) {
  const data = await (await expect(response, 200)).json();
  assert.equal(data.jsonrpc, '2.0');
  assert.equal(data.id, 1);
  return data.result;
}

const tool = (token, name, args, options) => rpc(token, 'tools/call', { name, arguments: args }, options);
const toolData = (result) => JSON.parse(result.content[0].text);
const codeFrom = (res) => new URL(res.headers.get('location')).searchParams.get('code');

bus.listen(0, host);
await once(bus, 'listening');
try {
  const bootEnv = { ...childEnv, CREDENTIALS_DIRECTORY: '', FLEET_MCP_PORT: '14631' };
  await assert.rejects(exec(process.execPath, [fileURLToPath(moduleUrl)], { env: bootEnv, timeout: 5000 }),
    (error) => error.code === 1 && /missing token-secret credential directory/.test(error.stderr));
  await assert.rejects(exec(process.execPath, ['--input-type=module', '--eval', serveScript(31)], { env: childEnv, timeout: 5000 }),
    (error) => error.code === 1 && /token-secret credential must contain at least 32 bytes/.test(error.stderr));
  await assert.rejects(exec(process.execPath, ['--input-type=module', '--eval', serveScript(32)], {
    env: { ...bootEnv, FLEET_BUS_UPSTREAM: 'https://outside.example' }, timeout: 5000,
  }), (error) => error.code === 1 && /FLEET_BUS_UPSTREAM must be a loopback HTTP origin/.test(error.stderr));
  pass('startup refuses missing or short credentials and a non-loopback upstream');

  await startGateway();
  const denied = await expect(rpc(null, 'tools/list'), 401);
  const prm = '/.well-known/oauth-protected-resource/fleet-mcp/mcp';
  assert.equal(denied.headers.get('www-authenticate'), `Bearer resource_metadata="${issuer}${prm}", scope="fleet"`);
  const protectedResource = await (await expect(request(prm), 200)).json();
  assert.equal(protectedResource.resource, resource);
  assert.deepEqual(protectedResource.authorization_servers, [issuer]);
  await expect(request('/.well-known/oauth-protected-resource'), 200);
  await expect(request(`${prm}/extra`), 404);
  const metadata = await (await expect(request('/.well-known/oauth-authorization-server'), 200)).json();
  assert.equal(metadata.issuer, issuer);
  assert.equal(metadata.registration_endpoint, `${issuer}/fleet-mcp/register`);
  assert.deepEqual(metadata.code_challenge_methods_supported, ['S256']);
  assert.equal(metadata.authorization_response_iss_parameter_supported, true);
  pass('bearer challenge and exact OAuth discovery routes');

  await expect(register('http://connector.example/callback'), 400);
  await expect(register('https://connector.example/callback#'), 400);
  await expect(register('http://localhost:54321/callback'), 201);
  await expect(register('http://127.0.0.1:54321/callback'), 201);
  const registered = await (await expect(register(), 201)).json();
  const { client_id: clientId } = registered;
  assert.deepEqual(registered.redirect_uris, [redirectUri]);
  const form = await expect(request(`/fleet-mcp/authorize?${new URLSearchParams(authorizeFields(clientId))}`), 200);
  assert.match(form.headers.get('content-security-policy'), /default-src 'none'/);
  const html = await form.text();
  assert.match(html, /name="lane_key"/);
  assert.ok(html.includes('&lt;script&gt;demo &amp; &#39;state&#39;&lt;/script&gt;'));
  assert.equal(html.includes(state), false);
  const beforeInvalidSignIn = seen.length;
  await expect(authorize(`${clientId}x`, goodKey), 400);
  await expect(authorize(clientId, goodKey, { redirect_uri: 'https://elsewhere.example/callback' }), 400);
  const badResource = await expect(authorize(clientId, goodKey, { resource: `${resource}/other` }), 303);
  assert.equal(new URL(badResource.headers.get('location')).searchParams.get('error'), 'invalid_target');
  const plainPkce = await expect(authorize(clientId, goodKey, { code_challenge_method: 'plain' }), 303);
  assert.equal(new URL(plainPkce.headers.get('location')).searchParams.get('error'), 'invalid_request');
  await expect(authorize(clientId, goodKey, {}, { Origin: 'https://elsewhere.example' }), 403);
  assert.equal(seen.length, beforeInvalidSignIn);
  const deniedKey = await expect(authorize(clientId, badKey), 401);
  assert.equal(deniedKey.headers.get('location'), null);
  const deniedLane = await expect(authorize(clientId, otherKey), 303);
  assert.equal(new URL(deniedLane.headers.get('location')).searchParams.get('error'), 'access_denied');
  pass('registration, escaped form, redirect and resource binding, denied keys and lanes');

  const authorization = await expect(authorize(clientId, goodKey), 303);
  const callback = new URL(authorization.headers.get('location'));
  assert.equal(callback.origin + callback.pathname, 'https://connector.example/callback');
  assert.equal(callback.searchParams.get('source'), 'duet');
  assert.equal(callback.searchParams.get('state'), state);
  assert.equal(callback.searchParams.get('iss'), issuer);
  const code = codeFrom(authorization);
  assert.ok(code);
  await expect(rpc(code, 'ping'), 401);
  const wrongPkce = await expect(exchange(clientId, code, { code_verifier: 'a'.repeat(43) }), 400);
  assert.deepEqual(await wrongPkce.json(), { error: 'invalid_grant' });
  await expect(exchange(clientId, code, { redirect_uri: 'https://connector.example/callback' }), 400);
  const races = await Promise.all([exchange(clientId, code), exchange(clientId, code)]);
  assert.deepEqual(races.map((res) => res.status).sort(), [200, 400]);
  const replay = races.find((res) => res.status === 400);
  assert.deepEqual(await replay.json(), { error: 'invalid_grant' });
  const credential = await races.find((res) => res.status === 200).json();
  const token = credential.access_token;
  assert.ok(token);
  assert.equal(credential.token_type, 'Bearer');
  assert.equal(credential.expires_in, 60);
  assert.equal(credential.refresh_token, undefined);
  assert.equal(credential.scope, 'fleet');
  const tampered = `${token[0] === 'a' ? 'b' : 'a'}${token.slice(1)}`;
  await expect(rpc(tampered, 'ping'), 401);
  await expect(rpc(token, 'ping', undefined, { headers: { Origin: 'https://elsewhere.example' } }), 403);
  await expect(request('/fleet-mcp/mcp', { headers: { Authorization: `Bearer ${token}` } }), 405);
  pass('PKCE exchange, concurrent code replay, wrong-purpose and tampered credentials');

  const initialize = await rpcResult(rpc(token, 'initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'demo', version: '1' } }));
  assert.equal(initialize.protocolVersion, '2025-11-25');
  assert.deepEqual(initialize.capabilities, { tools: {} });
  const initialized = await expect(rpc(token, 'notifications/initialized', undefined, { notification: true }), 202);
  assert.equal(await initialized.text(), '');
  assert.deepEqual(await rpcResult(rpc(token, 'ping')), {});
  const listed = await rpcResult(rpc(token, 'tools/list'));
  assert.deepEqual(listed.tools.map((entry) => entry.name), ['whoami', 'lanes', 'poll', 'read', 'send', 'ack', 'done']);
  assert.deepEqual(Object.keys(listed.tools.find((entry) => entry.name === 'send').inputSchema.properties),
    ['to', 'topic', 'subject', 'type', 'body', 'reply_to', 'branch', 'pr', 'paths', 'authorized']);
  assert.deepEqual(toolData(await rpcResult(tool(token, 'whoami'))), { ok: true, lane: 'joric-duet' });
  const discover = await rpcResult(rpc(token, 'server/discover', undefined, { modern: true }));
  assert.ok(discover.supportedVersions.includes('2026-07-28'));
  assert.equal(discover.resultType, 'complete');
  const modern = await rpcResult(rpc(token, 'tools/list', undefined, { modern: true }));
  assert.deepEqual(modern.tools, listed.tools);
  assert.equal(modern.resultType, 'complete');
  const mismatch = await expect(tool(token, 'whoami', {}, { modern: true, headers: { 'Mcp-Name': 'send' } }), 400);
  assert.equal((await mismatch.json()).error.code, -32020);
  const modernPing = await expect(rpc(token, 'ping', undefined, { modern: true }), 404);
  assert.equal((await modernPing.json()).error.code, -32601);
  pass('legacy initialization and current stateless MCP discovery and routing');

  const args = { to: 'main-a', topic: 'work', subject, type: 'task', body, reply_to: id,
    branch: 'demo/branch', pr: '42', paths: ['demo.txt'], authorized: false };
  const sent = await rpcResult(tool(token, 'send', args, { headers: { 'X-Real-IP': '192.0.2.8' } }));
  assert.deepEqual(toolData(sent), { ok: true, ids: [id] });
  assert.deepEqual(seen.at(-1), { path: '/fleet-bus/v1/send', query: undefined, method: 'POST',
    bearer: `Bearer ${goodKey}`, ip: '192.0.2.8', payload: {
      to: 'main-a', topic: 'work', subject, type: 'task', body, reply_to: id, authorized: false,
      refs: { branch: 'demo/branch', pr: '42', paths: ['demo.txt'] },
    } });
  for (const [name, args, method] of [['lanes', {}, 'GET'], ['ack', { id, body }, 'POST'], ['done', { id }, 'POST']]) {
    assert.deepEqual(toolData(await rpcResult(tool(token, name, args))), { ok: true });
    const last = seen.at(-1);
    assert.equal(last.path, `/fleet-bus/v1/${name}`);
    assert.equal(last.method, method);
    assert.equal(last.bearer, `Bearer ${goodKey}`);
    assert.deepEqual(last.payload, method === 'POST' ? args : undefined);
  }
  const missing = await rpcResult(tool(token, 'read', { id }));
  assert.equal(missing.isError, true);
  assert.deepEqual(toolData(missing), { status: 404, error: 'not found' });
  assert.equal(seen.at(-1).query, `id=${id}`);
  const failedPoll = await rpcResult(tool(token, 'poll', {}));
  assert.equal(failedPoll.isError, true);
  assert.deepEqual(toolData(failedPoll), { status: 503, error: 'upstream_error' });
  const refusal = await rpcResult(tool(token, 'send', { ...args, body: goodKey }));
  assert.equal(refusal.isError, true);
  assert.deepEqual(toolData(refusal), { status: 422, error: 'secret_refused' });
  const locked = await rpcResult(tool(token, 'send', { ...args, to: 'locked-lane' }));
  assert.equal(locked.isError, true);
  assert.deepEqual(toolData(locked), { status: 403, error: 'recipient not reachable from this lane' });
  const beforeUnlisted = seen.length;
  assert.equal((await (await expect(tool(token, 'wait'), 200)).json()).error.code, -32602);
  assert.equal(seen.length, beforeUnlisted);
  goodLane = 'main-a';
  const reassigned = await rpcResult(tool(token, 'send', args));
  assert.equal(reassigned.isError, true);
  assert.deepEqual(toolData(reassigned), { status: 403, error: 'lane_not_allowed' });
  assert.equal(seen.at(-1).path, '/fleet-bus/v1/whoami');
  goodLane = 'joric-duet';
  pass('tool routes, bearer and body mapping, sanitized errors, and lane recheck');

  const timedOut = await rpcResult(tool(token, 'send', { ...args, subject: slowSubject }));
  assert.equal(timedOut.isError, true);
  assert.deepEqual(toolData(timedOut), { status: 504, error: 'upstream_timeout' });
  assert.equal(seen.filter((entry) => entry.payload?.subject === slowSubject).length, 1);
  pass('a timed-out write is reported and is attempted once');

  const rateIp = { 'X-Real-IP': '192.0.2.77' };
  for (let i = 0; i < 10; i++) await expect(exchange(clientId, code, {}, rateIp), 400);
  const limited = await expect(exchange(clientId, code, {}, rateIp), 429);
  assert.ok(Number(limited.headers.get('retry-after')) > 0);
  await expect(exchange(clientId, code, {}, { 'X-Real-IP': '192.0.2.78' }), 400);
  const issuedBeforeRestart = codeFrom(await expect(authorize(clientId, goodKey), 303));
  await stopGateway();
  await startGateway(1);
  await expect(rpc(token, 'ping'), 200);
  await expect(exchange(clientId, code), 400);
  await expect(exchange(clientId, issuedBeforeRestart), 400);
  const shortCode = codeFrom(await expect(authorize(clientId, goodKey), 303));
  const shortToken = (await (await expect(exchange(clientId, shortCode), 200)).json()).access_token;
  await expect(rpc(shortToken, 'ping'), 200);
  await sleep(1100);
  const expired = await expect(rpc(shortToken, 'ping'), 401);
  assert.match(expired.headers.get('www-authenticate'), /error="invalid_token"/);
  pass('per-IP throttling, rejection of old codes after restart, and access expiry');

  await stopGateway();
  await startGateway(60, 43);
  await expect(rpc(token, 'ping'), 401);
  await expect(authorize(clientId, goodKey), 400);
  const rotatedClient = (await (await expect(register(), 201)).json()).client_id;
  const rotatedCode = codeFrom(await expect(authorize(rotatedClient, goodKey), 303));
  const rotatedToken = (await (await expect(exchange(rotatedClient, rotatedCode), 200)).json()).access_token;
  await expect(rpc(rotatedToken, 'ping'), 200);
  pass('secret rotation revokes old tokens and client IDs, and permits fresh sign-in');

  await stopGateway();
  for (const marker of [goodKey, badKey, otherKey, code, issuedBeforeRestart, shortCode, rotatedCode, token, shortToken,
    rotatedToken, subject, body, slowSubject]) {
    assert.equal(stdout.includes(marker) || stderr.includes(marker), false, 'sensitive data appeared in gateway logs');
  }
  assert.equal(stderr, '');
  const audits = stdout.split(/\r?\n/).filter((line) => line.startsWith('{')).map(JSON.parse);
  assert.equal(audits.length, requests);
  assert.ok(audits.some((audit) => audit.lane === 'joric-duet' && audit.action === 'send' && audit.status === 200));
  assert.ok(audits.every((audit) => Number.isFinite(Date.parse(audit.ts)) && typeof audit.action === 'string' && Number.isInteger(audit.status)));
  pass('one sanitized audit entry per request');
} finally {
  await stopGateway();
  await new Promise((resolve) => bus.close(resolve));
}

console.log(`PASS ${checks} Fleet MCP gateway checks`);
