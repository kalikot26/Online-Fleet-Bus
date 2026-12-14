import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { blocked } from '../mcp-gateway.mjs';
import { promisify } from 'node:util';
import { adminToken } from '../mcp-gateway.mjs';

const exec = promisify(execFile);
const moduleUrl = new URL('../mcp-gateway.mjs', import.meta.url);
const childEnv = process.platform === 'win32' ? { SystemRoot: process.env.SystemRoot } : {};
const host = '127.0.0.1';
const issuer = 'https://fleet.asrielchase.online';
const resource = `${issuer}/fleet-mcp/mcp`;
const redirectUri = 'https://connector.example/callback?source=duet';
const verifier = randomBytes(32).toString('base64url');
const challenge = createHash('sha256').update(verifier).digest('base64url');
const state = `"><script>demo & 'state'</script>`;
const subject = 'Demo private subject marker';
const body = 'Demo private body marker';
const slowSubject = 'Demo delayed write marker';
const id = '001800000000000-abcdef12';
const missingId = '001800000000000-abcdef13';
const strangerId = '001800000000000-abcdef14';
const fyiId = '001800000000000-abcdef15';
const stored = new Map([
  [id, { id, from: 'mo', to: 'joric-duet', type: 'task' }],
  [strangerId, { id: strangerId, from: 'cybernest', to: 'joric-duet', type: 'task' }],
  [fyiId, { id: fyiId, from: 'cybernest', to: 'joric-duet', type: 'fyi' }],
]);
const whoamiGate = { promise: null, waiting: false };
const readGate = { promise: null, waiting: false };
const webhookSecret = `whsec_${randomBytes(32).toString('base64')}`;
const stateDir = await mkdtemp(join(tmpdir(), 'fleet-mcp-test-'));
const seen = [];
const lanes = new Map();
const secrets = [];
let base;
let child;
let closed;
let fill = 42;
let stdout = '';
let stderr = '';
let requests = 0;
let checks = 0;
let ipCounter = 0;

function pass(description) {
  console.log(`ok ${++checks} - ${description}`);
}

// Accepts a bearer whose SHA-256 matches an enrolled digest, exactly as the real bus does.
const bus = http.createServer(async (req, res) => {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const [path, query] = req.url.split('?');
  const action = path.split('/').at(-1);
  const bearer = /^Bearer (\S+)$/.exec(req.headers.authorization ?? '')?.[1] ?? '';
  const payload = chunks.length ? JSON.parse(Buffer.concat(chunks)) : undefined;
  if (action === 'whoami' && whoamiGate.promise) {
    whoamiGate.waiting = true;
    await whoamiGate.promise;
  }
  if (action === 'read' && readGate.promise) {
    readGate.waiting = true;
    await readGate.promise;
  }
  const lane = lanes.get(createHash('sha256').update(bearer).digest('hex'));
  seen.push({ path, query, method: req.method, lane, payload, ip: req.headers['x-real-ip'] });
  if (bearer) secrets.push(bearer);
  let status = 200;
  let data = { ok: true };
  if (!lane) { status = 401; data = { ok: false, error: 'unauthorized' }; }
  else if (action === 'whoami') Object.assign(data, { lane, name: 'directory entry', lanes: ['every', 'lane'] });
  else if (action === 'send') {
    if (payload.subject === slowSubject) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.write('{"ok":true,');
      return;
    }
    if (payload.to === 'locked-lane') {
      status = 403;
      data = { ok: false, error: 'recipient not reachable from this lane' };
    } else if (payload.body.startsWith('fbk_')) {
      status = 422;
      data = { ok: false, error: 'refused: looks like a secret (fleet-key). Never put keys, passwords or tokens on the bus.' };
    } else data.ids = [id];
  }
  else if (action === 'read' && stored.has(new URLSearchParams(query).get('id'))) {
    data.message = stored.get(new URLSearchParams(query).get('id'));
  } else if (action === 'read') {
    status = 404;
    data = { ok: false, error: 'not found', detail: `${bearer} ${subject} ${body}` };
  } else if (action === 'poll') {
    status = 503;
    data = { ok: false, error: `${bearer} ${subject} ${body}` };
  }
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(data));
});

function serveScript(length, value = 42) {
  return `import { serve } from ${JSON.stringify(moduleUrl.href)}; await serve(Buffer.alloc(${length}, ${value}), 0);`;
}

async function startGateway(ttl = 60, value = 42, extraEnv = {}) {
  fill = value;
  child = spawn(process.execPath, ['--input-type=module', '--eval', serveScript(32, value)], {
    env: {
      ...childEnv, FLEET_BUS_UPSTREAM: `http://${host}:${bus.address().port}`,
      FLEET_MCP_ACCESS_TTL_S: String(ttl), FLEET_MCP_STATE: stateDir, ...extraEnv,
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

const auditLines = () => stdout.split(/\r?\n/).slice(0, -1).filter((line) => line.startsWith('{')).map(JSON.parse)
  .filter((audit) => audit.action !== 'event' && audit.action !== 'state');

async function stopGateway() {
  if (!child) return;
  // The gateway logs on response 'close', which can trail the client's response; let it land before killing.
  for (const deadline = Date.now() + 3000; auditLines().length < requests && Date.now() < deadline;) await sleep(20);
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
  // Spread sign-in traffic over IPs so only the rate-limit check trips the limiter.
  const spread = /authorize|token/.test(path) ? { 'X-Real-IP': `198.51.100.${++ipCounter % 250}` } : {};
  return request(path, { method: 'POST', body: form ? data : JSON.stringify(data), headers: {
    'Content-Type': form ? 'application/x-www-form-urlencoded' : 'application/json', ...spread, ...headers,
  } });
}

async function expect(response, status) {
  const result = await response;
  assert.equal(result.status, status);
  assert.equal(result.headers.get('cache-control'), 'no-store');
  return result;
}

const admin = (op, fields = {}, headers = {}) => post('/fleet-mcp/admin', { op, ...fields }, {
  Authorization: `Bearer ${adminToken(Buffer.alloc(32, fill))}`, ...headers,
});
async function enroll(lane, peers) {
  const enrolled = await (await expect(admin('enroll', { lane, peers }), 201)).json();
  assert.deepEqual(Object.keys(enrolled).sort(), ['digest', 'identity', 'lane', 'peers']);
  assert.match(enrolled.digest, /^[a-f0-9]{64}$/);
  lanes.set(enrolled.digest, lane);
  return enrolled;
}
const register = (uri = redirectUri, extra = {}) => post('/fleet-mcp/register', {
  redirect_uris: [uri], token_endpoint_auth_method: 'none', ...extra,
});
const authorizeFields = (clientId) => ({
  client_id: clientId, redirect_uri: redirectUri, response_type: 'code', state, resource,
  code_challenge: challenge, code_challenge_method: 'S256',
});
const authorizeGet = (clientId, extra = {}, ip = `198.51.100.${++ipCounter % 250}`) =>
  request(`/fleet-mcp/authorize?${new URLSearchParams({ ...authorizeFields(clientId), ...extra })}`, { headers: { 'X-Real-IP': ip } });
const proceed = (handle, headers = {}) => post('/fleet-mcp/authorize', new URLSearchParams({ request: handle }), headers);
async function pairing(clientId, ip) {
  const html = await (await expect(authorizeGet(clientId, {}, ip), 200)).text();
  return { html, code: /<strong>([A-Z2-9]{4}-[A-Z2-9]{4})<\/strong>/.exec(html)[1], handle: /name="request" value="([^"]+)"/.exec(html)[1] };
}
async function signIn(clientId, identity) {
  const { code, handle } = await pairing(clientId);
  await expect(admin('approve', { pairing: code, identity }), 200);
  return codeFrom(await expect(proceed(handle), 303));
}
const exchange = (clientId, code, extra = {}, headers = {}) => post('/fleet-mcp/token', new URLSearchParams({
  grant_type: 'authorization_code', client_id: clientId, code, redirect_uri: redirectUri,
  code_verifier: verifier, resource, ...extra,
}), headers);
const refresh = (clientId, token) => post('/fleet-mcp/token', new URLSearchParams({
  grant_type: 'refresh_token', client_id: clientId, refresh_token: token,
}));
async function credentialFor(clientId, identity) {
  return (await expect(exchange(clientId, await signIn(clientId, identity)), 200)).json();
}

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
const callbackError = (res) => new URL(res.headers.get('location')).searchParams.get('error');
const whoamiCalls = () => seen.filter((entry) => entry.path.endsWith('/whoami')).length;
const challengeHeader = `Bearer resource_metadata="${issuer}/.well-known/oauth-protected-resource/fleet-mcp/mcp", scope="fleet"`;
const markers = [webhookSecret, subject, body, slowSubject];

bus.listen(0, host);
await once(bus, 'listening');
try {
  const bootEnv = { ...childEnv, CREDENTIALS_DIRECTORY: '', FLEET_MCP_PORT: '14631' };
  const upstreamEnv = { FLEET_BUS_UPSTREAM: `http://${host}:${bus.address().port}` };
  await assert.rejects(exec(process.execPath, [fileURLToPath(moduleUrl)], { env: bootEnv, timeout: 5000 }),
    (error) => error.code === 1 && /missing token-secret credential directory/.test(error.stderr));
  await assert.rejects(exec(process.execPath, ['--input-type=module', '--eval', serveScript(31)], { env: childEnv, timeout: 5000 }),
    (error) => error.code === 1 && /token-secret credential must contain at least 32 bytes/.test(error.stderr));
  await assert.rejects(exec(process.execPath, ['--input-type=module', '--eval', serveScript(32)], {
    env: { ...bootEnv, FLEET_BUS_UPSTREAM: 'https://outside.example', FLEET_MCP_STATE: stateDir }, timeout: 5000,
  }), (error) => error.code === 1 && /FLEET_BUS_UPSTREAM must be a loopback HTTP origin/.test(error.stderr));
  await assert.rejects(exec(process.execPath, ['--input-type=module', '--eval', serveScript(32)], {
    env: { ...childEnv, ...upstreamEnv }, timeout: 5000,
  }), (error) => error.code === 1 && /set STATE_DIRECTORY or FLEET_MCP_STATE/.test(error.stderr));
  const brokenDir = await mkdtemp(join(tmpdir(), 'fleet-mcp-broken-'));
  await writeFile(join(brokenDir, 'gateway-state.json'), '{"v":1,"identities":[]}');
  await assert.rejects(exec(process.execPath, ['--input-type=module', '--eval', serveScript(32)], {
    env: { ...childEnv, ...upstreamEnv, FLEET_MCP_STATE: brokenDir }, timeout: 5000,
  }), (error) => error.code === 1 && /malformed gateway-state\.json/.test(error.stderr));
  await assert.rejects(exec(process.execPath, ['--input-type=module', '--eval', serveScript(32)], {
    env: { ...childEnv, ...upstreamEnv, FLEET_MCP_STATE: stateDir, FLEET_MCP_ACCESS_TTL_S: '3601' }, timeout: 5000,
  }), (error) => error.code === 1 && /invalid FLEET_MCP_ACCESS_TTL_S/.test(error.stderr));
  await rm(brokenDir, { recursive: true, force: true });
  pass('startup refuses missing or short credentials, a non-loopback upstream, a missing or malformed state, a long access TTL');

  await startGateway();
  const denied = await expect(rpc(null, 'tools/list'), 401);
  const prm = '/.well-known/oauth-protected-resource/fleet-mcp/mcp';
  assert.equal(denied.headers.get('www-authenticate'), challengeHeader);
  const protectedResource = await (await expect(request(prm), 200)).json();
  assert.equal(protectedResource.resource, resource);
  assert.deepEqual(protectedResource.authorization_servers, [issuer]);
  await expect(request('/.well-known/oauth-protected-resource'), 200);
  await expect(request(`${prm}/extra`), 404);
  const metadata = await (await expect(request('/.well-known/oauth-authorization-server'), 200)).json();
  assert.equal(metadata.issuer, issuer);
  assert.equal(metadata.registration_endpoint, `${issuer}/fleet-mcp/register`);
  assert.deepEqual(metadata.grant_types_supported, ['authorization_code', 'refresh_token']);
  assert.deepEqual(metadata.code_challenge_methods_supported, ['S256']);
  assert.equal(metadata.authorization_response_iss_parameter_supported, true);
  pass('bearer challenge and exact OAuth discovery routes with refresh tokens');

  const unknownPath = await (await expect(request('/fleet-mcp/nothing'), 404)).text();
  const goodAdmin = `Bearer ${adminToken(Buffer.alloc(32, 42))}`;
  for (const headers of [{ Authorization: '' }, { Authorization: `Bearer ${adminToken(Buffer.alloc(32, 7))}` },
    { 'X-Forwarded-Proto': 'https' }, { 'X-Real-IP': '192.0.2.5' }, { 'X-Forwarded-For': '192.0.2.5' },
    { 'CF-Connecting-IP': '192.0.2.5' }]) {
    const rejected = await expect(admin('list', {}, headers), 404);
    assert.equal(await rejected.text(), unknownPath);
  }
  await expect(request('/fleet-mcp/admin', { headers: { Authorization: goodAdmin } }), 404);
  await expect(admin('enroll', { lane: 'joric-duet', peers: ['joric-duet'] }), 400);
  await expect(admin('enroll', { lane: 'all', peers: ['mo'] }), 400);
  await expect(admin('enroll', { lane: 'joric-duet', peers: ['all'] }), 400);
  await expect(admin('enroll', { lane: 'joric-duet', peers: [] }), 400);
  await expect(admin('enroll', { lane: 'joric-duet', peers: ['mo', 'mo'] }), 400);
  await expect(admin('nothing'), 400);
  const duet = await enroll('joric-duet', ['mo', 'main-a', 'locked-lane']);
  assert.match(duet.identity, /^joric-duet\.[a-f0-9]{8}$/);
  await expect(admin('enroll', { lane: 'joric-duet', peers: ['mo'] }), 409);
  pass('admin endpoint hides itself without the loopback admin token, and enrollment validates lanes and peers');

  await expect(register('http://connector.example/callback'), 400);
  await expect(register('https://connector.example/callback#'), 400);
  await expect(register('http://localhost:54321/callback'), 201);
  await expect(register('http://127.0.0.1:54321/callback'), 201);
  const registered = await (await expect(register(), 201)).json();
  const { client_id: clientId } = registered;
  assert.deepEqual(registered.redirect_uris, [redirectUri]);
  assert.deepEqual(registered.grant_types, ['authorization_code', 'refresh_token']);
  const form = await expect(authorizeGet(clientId), 200);
  assert.match(form.headers.get('content-security-policy'), /default-src 'none'/);
  assert.match(form.headers.get('content-security-policy'), /form-action 'self' https:\/\/connector\.example$/);
  const html = await form.text();
  assert.doesNotMatch(html, /lane_key|password/i);
  assert.match(html, /<strong>[A-Z2-9]{4}-[A-Z2-9]{4}<\/strong>/);
  assert.ok(html.includes('https://connector.example is asking'));
  assert.equal(html.includes(state), false);
  assert.equal(html.includes('<script'), false);
  await expect(authorizeGet(`${clientId}x`), 400);
  await expect(authorizeGet(clientId, { redirect_uri: 'https://elsewhere.example/callback' }), 400);
  assert.equal(callbackError(await expect(authorizeGet(clientId, { resource: `${resource}/other` }), 303)), 'invalid_target');
  assert.equal(callbackError(await expect(authorizeGet(clientId, { code_challenge_method: 'plain' }), 303)), 'invalid_request');
  assert.equal(seen.length, 0);
  pass('registration, escaped pairing page without key input, redirect and resource binding');

  const first = await pairing(clientId);
  await expect(proceed(first.handle, { Origin: 'https://elsewhere.example' }), 403);
  await expect(proceed('unknown-request'), 400);
  assert.ok((await (await expect(proceed(first.handle), 200)).text()).includes(first.code));
  const pending = (await (await expect(admin('pending'), 200)).json()).pending;
  const listed = pending.find((entry) => entry.pairing === first.code);
  assert.deepEqual(Object.keys(listed).sort(), ['age_s', 'origin', 'pairing', 'redirect_uri']);
  assert.equal(listed.origin, 'https://connector.example');
  await expect(admin('approve', { pairing: first.code, identity: 'joric-duet.00000000' }), 404);
  await expect(admin('approve', { pairing: 'AAAA-AAAA', identity: duet.identity }), 404);
  const approved = await (await expect(admin('approve', { pairing: first.code.toLowerCase(), identity: duet.identity }), 200)).json();
  assert.deepEqual(approved, { identity: duet.identity, lane: 'joric-duet', origin: 'https://connector.example' });
  await expect(admin('approve', { pairing: first.code, identity: duet.identity }), 404);
  const authorization = await expect(proceed(first.handle), 303);
  const callback = new URL(authorization.headers.get('location'));
  assert.equal(callback.origin + callback.pathname, 'https://connector.example/callback');
  assert.equal(callback.searchParams.get('source'), 'duet');
  assert.equal(callback.searchParams.get('state'), state);
  assert.equal(callback.searchParams.get('iss'), issuer);
  const code = codeFrom(authorization);
  assert.ok(code);
  await expect(proceed(first.handle), 400);
  const rejectedPairing = await pairing(clientId);
  await expect(admin('deny', { pairing: rejectedPairing.code }), 200);
  assert.equal(callbackError(await expect(proceed(rejectedPairing.handle), 303)), 'access_denied');
  const capIp = '192.0.2.200';
  const held = [await pairing(clientId, capIp), await pairing(clientId, capIp), await pairing(clientId, capIp)];
  const capped = await expect(authorizeGet(clientId, {}, capIp), 429);
  const retryPairing = Number(capped.headers.get('retry-after'));
  assert.ok(retryPairing > 590 && retryPairing <= 600);
  await expect(authorizeGet(clientId, {}, '192.0.2.201'), 200);
  await expect(admin('approve', { pairing: held[0].code, identity: duet.identity }), 200);
  await pairing(clientId, capIp);
  await expect(authorizeGet(clientId, {}, capIp), 429);
  assert.equal(seen.length, 0);
  pass('pairing approval, denial, single-use request handles, origin check and per-IP cap on unanswered requests');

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
  assert.ok(credential.refresh_token);
  assert.equal(credential.scope, 'fleet');
  const tampered = `${token[0] === 'a' ? 'b' : 'a'}${token.slice(1)}`;
  await expect(rpc(tampered, 'ping'), 401);
  await expect(rpc(credential.refresh_token, 'ping'), 401);
  await expect(rpc(token, 'ping', undefined, { headers: { Origin: 'https://elsewhere.example' } }), 403);
  await expect(request('/fleet-mcp/mcp', { headers: { Authorization: `Bearer ${token}` } }), 405);
  pass('PKCE exchange, concurrent code replay, wrong-purpose and tampered credentials');

  const family = await credentialFor(clientId, duet.identity);
  const otherClient = (await (await expect(register('https://other.example/cb'), 201)).json()).client_id;
  assert.deepEqual(await (await expect(refresh(otherClient, family.refresh_token), 400)).json(), { error: 'invalid_grant' });
  assert.deepEqual(await (await expect(refresh(`${clientId}x`, family.refresh_token), 400)).json(), { error: 'invalid_client' });
  await expect(refresh(clientId, family.access_token), 400);
  const rotated = await (await expect(refresh(clientId, family.refresh_token), 200)).json();
  assert.notEqual(rotated.refresh_token, family.refresh_token);
  assert.equal(rotated.expires_in, 60);
  const graced = await (await expect(refresh(clientId, family.refresh_token), 200)).json();
  await expect(rpc(graced.access_token, 'ping'), 200);
  const rotatedAgain = await (await expect(refresh(clientId, graced.refresh_token), 200)).json();
  await expect(rpc(rotatedAgain.access_token, 'ping'), 200);
  assert.deepEqual(await (await expect(refresh(clientId, family.refresh_token), 400)).json(), { error: 'invalid_grant' });
  await expect(refresh(clientId, rotatedAgain.refresh_token), 400);
  await expect(rpc(rotatedAgain.access_token, 'ping'), 401);
  await expect(rpc(family.access_token, 'ping'), 401);
  await expect(rpc(token, 'ping'), 200);
  pass('refresh rotation, client binding, retry grace and reuse detection that ends the family');

  const initialize = await rpcResult(rpc(token, 'initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'demo', version: '1' } }));
  assert.equal(initialize.protocolVersion, '2025-11-25');
  assert.deepEqual(initialize.capabilities, { tools: {}, events: {} });
  const initialized = await expect(rpc(token, 'notifications/initialized', undefined, { notification: true }), 202);
  assert.equal(await initialized.text(), '');
  assert.deepEqual(await rpcResult(rpc(token, 'ping')), {});
  const tools = await rpcResult(rpc(token, 'tools/list'));
  assert.deepEqual(tools.tools.map((entry) => entry.name), ['whoami', 'poll', 'read', 'send', 'ack', 'done']);
  assert.deepEqual(Object.keys(tools.tools.find((entry) => entry.name === 'send').inputSchema.properties),
    ['to', 'topic', 'subject', 'type', 'body', 'reply_to', 'branch', 'pr', 'paths']);
  assert.doesNotMatch(JSON.stringify(tools), /all other lanes|authorized/);
  const beforeWhoami = whoamiCalls();
  assert.deepEqual(toolData(await rpcResult(tool(token, 'whoami'))), { lane: 'joric-duet', identity: duet.identity, peers: ['mo', 'main-a', 'locked-lane'] });
  assert.equal(whoamiCalls(), beforeWhoami + 1);
  const discover = await rpcResult(rpc(token, 'server/discover', undefined, { modern: true }));
  assert.ok(discover.supportedVersions.includes('2026-07-28'));
  assert.deepEqual(discover.capabilities, { tools: {}, events: {} });
  assert.equal(discover.resultType, 'complete');
  const modern = await rpcResult(rpc(token, 'tools/list', undefined, { modern: true }));
  assert.deepEqual(modern.tools, tools.tools);
  assert.equal(modern.resultType, 'complete');
  const mismatch = await expect(tool(token, 'whoami', {}, { modern: true, headers: { 'Mcp-Name': 'send' } }), 400);
  assert.equal((await mismatch.json()).error.code, -32020);
  const modernPing = await expect(rpc(token, 'ping', undefined, { modern: true }), 404);
  assert.equal((await modernPing.json()).error.code, -32601);
  pass('legacy initialization and current stateless MCP discovery and routing with the events capability');

  const events = (await rpcResult(rpc(token, 'events/list'))).events;
  assert.deepEqual(events.map((event) => [event.name, event.delivery]), [['fleet.mail', ['webhook']]]);
  assert.deepEqual(events[0].payloadSchema.required, ['id']);
  assert.deepEqual(Object.keys(events[0].payloadSchema.properties), ['id']);
  assert.equal((await rpcResult(rpc(token, 'events/list', undefined, { modern: true }))).events[0].name, 'fleet.mail');
  const subscribe = (delivery, extra = {}, options) => rpc(token, 'events/subscribe', {
    name: 'fleet.mail', arguments: {}, delivery: { mode: 'webhook', url: 'https://hooks.example/fleet', secret: webhookSecret, ...delivery }, ...extra,
  }, options);
  const rpcErr = async (response, status = 200) => (await (await expect(response, status)).json()).error;
  assert.deepEqual(await rpcErr(subscribe({}, { name: 'fleet.other' })), { code: -32602, message: 'Invalid params', data: { kind: 'event' } });
  for (const [delivery, extra] of [
    [{ url: 'http://hooks.example/fleet' }], [{ url: 'https://127.0.0.1/fleet' }], [{ url: 'https://[::1]/fleet' }],
    [{ url: 'https://10.1.2.3/fleet' }], [{ url: 'https://169.254.169.254/latest' }], [{ url: 'https://[fd00::1]/x' }],
    [{ url: 'https://user:pw@hooks.example/x' }], [{ url: 'https://hooks.example/x#frag' }], [{ url: 'http://localhost:9/x' }],
    [{ secret: 'whsec_c2hvcnQ=' }], [{ secret: 'not-a-secret' }], [{ secret: `whsec_${randomBytes(80).toString('base64')}` }],
    [{ secret: `whsec_${randomBytes(23).toString('base64')}` }], [{ secret: `whsec_${randomBytes(65).toString('base64')}` }],
    [{ secret: `whsec_${randomBytes(23).toString('base64url')}` }], [{ secret: `whsec_${randomBytes(65).toString('base64url')}` }],
    [{ secret: `whsec_${randomBytes(32).toString('base64')}=` }], [{ secret: `whsec_${randomBytes(32).toString('base64')}A` }],
    [{ secret: `whsec_${randomBytes(32).toString('base64').slice(0, -1)}!` }],
    [{ url: `https://hooks.example/${'a'.repeat(4097)}` }], [{ url: 'http://192.168.1.10/fleet' }],
    [{ mode: 'poll' }], [{}, { arguments: { lane: 'mo' } }], [{}, { arguments: [] }], [{}, { arguments: 'x' }], [{}, { ttlMs: 'forever' }],
    [{}, { ttlMs: 1.5 }], [{}, { ttlMs: -1 }], [{}, { ttlMs: 1e300 }], [{}, { ttlMs: '3600000' }],
  ]) assert.equal((await rpcErr(subscribe(delivery, extra))).code, -32602);
  assert.equal((await rpcErr(subscribe({}, { name: 'x' }, { modern: true }), 400)).code, -32602);
  const blockedCallback = { code: -32015, message: 'Callback endpoint error', data: { reason: 'blocked_address' } };
  assert.deepEqual(await rpcErr(subscribe({ url: 'https://localhost:9/fleet' })), blockedCallback);
  // ChatGPT's shapes pass validation and reach callback verification (refused here only because localhost is not public).
  const keyBytes = Buffer.from(webhookSecret.slice(6), 'base64');
  for (const [delivery, extra] of [
    [{}, { arguments: null }], [{}, { arguments: undefined }],
    [{ secret: webhookSecret.replace(/=+$/, '') }], [{ secret: `whsec_${keyBytes.toString('base64url')}` }],
    [{ url: `https://localhost:9/${'a'.repeat(4000)}` }],
  ]) assert.deepEqual(await rpcErr(subscribe({ url: 'https://localhost:9/fleet', ...delivery }, extra)), blockedCallback);
  // Public IPv4 must pass: an IPv6 rule for ::ffff:0:0/96 once blocked every IPv4 callback address.
  for (const address of ['104.18.38.184', '172.64.149.72', '8.8.8.8', '2a06:98c1:3103::6812:26b8', '2606:4700::1']) {
    assert.equal(blocked(address), false, `public ${address}`);
  }
  for (const address of ['10.1.2.3', '172.16.0.1', '192.168.1.1', '127.0.0.1', '169.254.169.254', '100.64.0.1', '0.0.0.0',
    '::1', '::', '::ffff:10.1.2.3', '::ffff:8.8.8.8', '64:ff9b::808:808', 'fd00::1', 'fe80::1', '2001:db8::1']) {
    assert.equal(blocked(address), true, `private ${address}`);
  }
  const subscribeAudits = () => auditLines().filter((line) => line.action === 'events/subscribe');
  const reasons = ['name', 'url', 'secret', 'arguments', 'delivery', 'ttlMs', 'blocked_address'];
  const audited = () => reasons.every((reason) => subscribeAudits().some((line) => line.reason === reason));
  for (const deadline = Date.now() + 3000; !audited() && Date.now() < deadline;) await sleep(20);
  for (const reason of reasons) {
    assert.ok(subscribeAudits().some((line) => line.reason === reason && line.status === 200), `audit reason ${reason}`);
  }
  assert.ok(subscribeAudits().every((line) => /^[a-z_A-Z]+$/.test(line.reason ?? 'none')));
  assert.deepEqual(await rpcResult(rpc(token, 'events/unsubscribe', { name: 'fleet.mail', arguments: {}, delivery: { mode: 'webhook', url: 'https://hooks.example/fleet' } })), {});
  pass('events list, subscription validation refusing http, private, credentialed and malformed callbacks and secrets, accepting ChatGPT request shapes, audited refusal reasons');

  const args = { to: 'main-a', topic: 'work', subject, type: 'task', body, reply_to: id,
    branch: 'demo/branch', pr: '42', paths: ['demo.txt'] };
  const sent = await rpcResult(tool(token, 'send', args, { headers: { 'X-Real-IP': '192.0.2.8' } }));
  assert.deepEqual(toolData(sent), { ok: true, ids: [id] });
  assert.equal(whoamiCalls(), beforeWhoami + 1);
  assert.deepEqual(seen.at(-1), { path: '/fleet-bus/v1/send', query: undefined, method: 'POST',
    lane: 'joric-duet', ip: '192.0.2.8', payload: {
      to: 'main-a', topic: 'work', subject, type: 'task', body, reply_to: id,
      refs: { branch: 'demo/branch', pr: '42', paths: ['demo.txt'] },
    } });
  const beforeRefused = seen.length;
  for (const to of ['all', 'cybernest', 'joric-duet']) {
    const refused = await rpcResult(tool(token, 'send', { ...args, to }));
    assert.equal(refused.isError, true);
    assert.deepEqual(toolData(refused), { status: 403, error: 'recipient not allowed for this lane' });
  }
  assert.equal((await rpcResult(tool(token, 'send', { ...args, authorized: true }))).isError, true);
  const huge = '€'.repeat(8000);
  for (const [name, input] of [['send', { ...args, body: huge }], ['ack', { id, body: huge }]]) {
    const tooLarge = await rpcResult(tool(token, name, input));
    assert.equal(tooLarge.isError, true);
    assert.deepEqual(toolData(tooLarge), { status: 413, error: 'body too large' });
  }
  assert.equal(seen.length, beforeRefused);
  for (const [name, input] of [['ack', { id, body }], ['done', { id }]]) {
    assert.deepEqual(toolData(await rpcResult(tool(token, name, input))), { ok: true });
    const last = seen.at(-1);
    assert.equal(last.path, `/fleet-bus/v1/${name}`);
    assert.equal(last.method, 'POST');
    assert.equal(last.lane, 'joric-duet');
    assert.deepEqual(last.payload, input);
  }
  const stranger = await rpcResult(tool(token, 'ack', { id: strangerId, body }));
  assert.deepEqual(toolData(stranger), { status: 403, error: 'recipient not allowed for this lane' });
  assert.equal(seen.at(-1).path, '/fleet-bus/v1/read');
  assert.deepEqual(toolData(await rpcResult(tool(token, 'ack', { id: fyiId }))), { ok: true });
  assert.equal(seen.at(-1).path, '/fleet-bus/v1/ack');
  assert.deepEqual(toolData(await rpcResult(tool(token, 'ack', { id: missingId }))), { status: 404, error: 'not found' });
  assert.equal(seen.at(-1).path, '/fleet-bus/v1/read');
  // The client aborts while ack waits on the bus read: the ack must never reach the bus.
  const acks = () => seen.filter((entry) => entry.path.endsWith('/ack')).length;
  const acksBefore = acks();
  const abort = new AbortController();
  readGate.promise = new Promise((resolve) => { readGate.release = resolve; });
  const abandoned = request('/fleet-mcp/mcp', { method: 'POST', signal: abort.signal, headers: {
    'Content-Type': 'application/json', 'MCP-Protocol-Version': '2025-11-25', Authorization: `Bearer ${token}` },
  body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'ack', arguments: { id } } }) })
    .then(() => 'answered', () => 'aborted');
  const auditSeen = (match) => stdout.split(/\r?\n/).filter((line) => line.startsWith('{')).map(JSON.parse).some(match);
  try {
    for (const deadline = Date.now() + 5000; !readGate.waiting && Date.now() < deadline;) await sleep(10);
    assert.ok(readGate.waiting, 'the ack never reached the bus read');
    abort.abort();
    assert.equal(await abandoned, 'aborted');
    for (const deadline = Date.now() + 5000; Date.now() < deadline; await sleep(10)) {
      if (auditSeen((audit) => audit.action === 'ack' && audit.status === 499)) break;
    }
    assert.ok(auditSeen((audit) => audit.action === 'ack' && audit.status === 499));
  } finally {
    readGate.promise = null;
    readGate.release();
  }
  await sleep(300);
  assert.equal(acks(), acksBefore);
  const missing = await rpcResult(tool(token, 'read', { id: missingId }));
  assert.equal(missing.isError, true);
  assert.deepEqual(toolData(missing), { status: 404, error: 'not found' });
  assert.equal(seen.at(-1).query, `id=${missingId}`);
  const failedPoll = await rpcResult(tool(token, 'poll', {}));
  assert.equal(failedPoll.isError, true);
  assert.deepEqual(toolData(failedPoll), { status: 503, error: 'upstream_error' });
  const refusal = await rpcResult(tool(token, 'send', { ...args, body: `fbk_${'x'.repeat(30)}` }));
  assert.equal(refusal.isError, true);
  assert.deepEqual(toolData(refusal), { status: 422, error: 'secret_refused' });
  const locked = await rpcResult(tool(token, 'send', { ...args, to: 'locked-lane' }));
  assert.equal(locked.isError, true);
  assert.deepEqual(toolData(locked), { status: 403, error: 'recipient not reachable from this lane' });
  const beforeUnlisted = seen.length;
  assert.equal((await (await expect(tool(token, 'wait'), 200)).json()).error.code, -32602);
  assert.equal((await (await expect(tool(token, 'lanes'), 200)).json()).error.code, -32602);
  assert.equal(seen.length, beforeUnlisted);
  assert.equal(whoamiCalls(), beforeWhoami + 1);
  pass('tool routes, peer and size refusals before the bus, body mapping, sanitized errors, cached lane check');

  lanes.set(duet.digest, 'main-a');
  const reassignedToken = (await credentialFor(clientId, duet.identity)).access_token;
  const reassigned = await rpcResult(tool(reassignedToken, 'send', args));
  assert.equal(reassigned.isError, true);
  assert.deepEqual(toolData(reassigned), { status: 403, error: 'lane_not_allowed' });
  assert.equal(seen.at(-1).path, '/fleet-bus/v1/whoami');
  lanes.delete(duet.digest);
  const rejectedCall = await expect(tool(token, 'poll', {}), 401);
  assert.equal(rejectedCall.headers.get('www-authenticate'), `${challengeHeader}, error="invalid_token"`);
  assert.equal(seen.at(-1).path, '/fleet-bus/v1/poll');
  const beforeRecheck = whoamiCalls();
  await expect(tool(token, 'poll', {}), 401);
  assert.equal(whoamiCalls(), beforeRecheck + 1);
  lanes.set(duet.digest, 'joric-duet');
  assert.equal(toolData(await rpcResult(tool(token, 'whoami'))).lane, 'joric-duet');
  lanes.delete(duet.digest);
  const rejectedAck = await expect(tool(token, 'ack', { id }), 401);
  assert.equal(rejectedAck.headers.get('www-authenticate'), `${challengeHeader}, error="invalid_token"`);
  assert.equal(seen.at(-1).path, '/fleet-bus/v1/read');
  lanes.set(duet.digest, 'joric-duet');
  assert.equal(toolData(await rpcResult(tool(token, 'whoami'))).lane, 'joric-duet');
  pass('lane recheck for new tokens, and a bus-rejected key returns an OAuth invalid_token challenge');

  const timedOut = await rpcResult(tool(token, 'send', { ...args, subject: slowSubject }));
  assert.equal(timedOut.isError, true);
  assert.deepEqual(toolData(timedOut), { status: 504, error: 'upstream_timeout' });
  assert.equal(seen.filter((entry) => entry.payload?.subject === slowSubject).length, 1);
  pass('a timed-out write is reported and is attempted once');

  const beforeRevoke = await credentialFor(clientId, duet.identity);
  const pendingCode = await signIn(clientId, duet.identity);
  const pendingPairing = await pairing(clientId);
  await expect(admin('approve', { pairing: pendingPairing.code, identity: duet.identity }), 200);
  // Revoke while a tool call waits on the bus lane check: the call must not reach the bus afterwards.
  whoamiGate.promise = new Promise((resolve) => { whoamiGate.release = resolve; });
  const inFlight = tool(beforeRevoke.access_token, 'send', args);
  const settled = inFlight.then(() => true, () => true);
  // Bounded: stop waiting if the call settles or 5 s pass, and always open the gate.
  for (const deadline = Date.now() + 5000; !whoamiGate.waiting && Date.now() < deadline;) {
    if (await Promise.race([settled, sleep(10).then(() => false)])) break;
  }
  let revoked;
  const sendsBeforeRevoke = seen.filter((entry) => entry.path.endsWith('/send')).length;
  try {
    assert.ok(whoamiGate.waiting, 'the tool call never reached the bus lane check');
    revoked = await (await expect(admin('revoke', { identity: duet.identity }), 200)).json();
  } finally {
    whoamiGate.promise = null;
    whoamiGate.release();
  }
  const cut = await expect(inFlight, 401);
  assert.equal(cut.headers.get('www-authenticate'), `${challengeHeader}, error="invalid_token"`);
  assert.equal(seen.filter((entry) => entry.path.endsWith('/send')).length, sendsBeforeRevoke);
  assert.equal(revoked.identity, duet.identity);
  assert.ok(revoked.grants >= 2);
  const revokedCall = await expect(rpc(beforeRevoke.access_token, 'ping'), 401);
  assert.equal(revokedCall.headers.get('www-authenticate'), `${challengeHeader}, error="invalid_token"`);
  await expect(tool(token, 'whoami'), 401);
  assert.deepEqual(await (await expect(refresh(clientId, beforeRevoke.refresh_token), 400)).json(), { error: 'invalid_grant' });
  await expect(exchange(clientId, pendingCode), 400);
  assert.equal(callbackError(await expect(proceed(pendingPairing.handle), 303)), 'access_denied');
  const listing = (await (await expect(admin('list'), 200)).json()).identities;
  assert.deepEqual(listing.find((entry) => entry.identity === duet.identity),
    { identity: duet.identity, lane: 'joric-duet', peers: ['mo', 'main-a', 'locked-lane'], enabled: false, gen: 2, grants: 0, subscriptions: 0 });
  const unpaired = await pairing(clientId);
  await expect(admin('approve', { pairing: unpaired.code, identity: duet.identity }), 404);
  const duet2 = await enroll('joric-duet', ['mo', 'main-a']);
  assert.notEqual(duet2.identity, duet.identity);
  assert.notEqual(duet2.digest, duet.digest);
  const fresh = await credentialFor(clientId, duet2.identity);
  assert.equal(toolData(await rpcResult(tool(fresh.access_token, 'whoami'))).identity, duet2.identity);
  pass('revocation ends access, refresh, codes and approvals at once; the lane re-enrolls under a new identity and key');

  // Storage outage: nothing is issued or accepted until state is durable, and revoke containment stays.
  const blocker = join(stateDir, 'gateway-state.json.tmp');
  const readState = async () => JSON.parse(await readFile(join(stateDir, 'gateway-state.json'), 'utf8'));
  const familiesBefore = Object.keys((await readState()).grants);
  const durable = await credentialFor(clientId, duet2.identity);
  const durableFamily = Object.keys((await readState()).grants).find((fam) => !familiesBefore.includes(fam));
  const unsubscribeNothing = () => rpc(durable.access_token, 'events/unsubscribe',
    { name: 'fleet.mail', arguments: {}, delivery: { mode: 'webhook', url: 'https://hooks.example/none' } });
  const outageCode = await signIn(clientId, duet2.identity);
  await mkdir(blocker);
  assert.deepEqual(await (await expect(admin('enroll', { lane: 'outage-lane', peers: ['mo'] }), 503)).json(), { error: 'temporarily_unavailable' });
  await expect(exchange(clientId, outageCode), 503);
  await expect(unsubscribeNothing(), 503);
  await expect(refresh(clientId, durable.refresh_token), 503);
  await expect(refresh(clientId, durable.refresh_token), 503);
  await rm(blocker, { recursive: true });
  const stateReasons = () => stdout.split(/\r?\n/).filter((line) => line.includes('"action":"state"')).map((line) => JSON.parse(line).reason);
  const recoveredLogs = async (count) => {
    for (const deadline = Date.now() + 2000; Date.now() < deadline; await sleep(20)) {
      if (stateReasons().filter((reason) => reason === 'save_recovered').length >= count) break;
    }
    return stateReasons().filter((reason) => reason === 'save_recovered').length;
  };
  assert.equal(await recoveredLogs(0), 0);
  // The no-op unsubscribe is the first write after recovery: it must flush before answering.
  assert.deepEqual(await rpcResult(unsubscribeNothing()), {});
  assert.equal(await recoveredLogs(1), 1);
  // The failed rotations were rolled back, so the flushed family still expects the presented token.
  assert.equal((await readState()).grants[durableFamily].n, 0);
  const recovered = await (await expect(exchange(clientId, outageCode), 200)).json();
  await expect(rpc(recovered.access_token, 'ping'), 200);
  await expect(refresh(clientId, durable.refresh_token), 200);
  assert.equal((await (await expect(admin('list'), 200)).json()).identities.some((entry) => entry.lane === 'outage-lane'), false);
  const outage = await enroll('outage-lane', ['mo']);
  const outageSession = await credentialFor(clientId, outage.identity);
  await mkdir(blocker);
  assert.deepEqual(await (await expect(admin('revoke', { identity: outage.identity }), 503)).json(), { error: 'revoked_in_memory_not_persisted' });
  await expect(rpc(outageSession.access_token, 'ping'), 401);
  await expect(refresh(clientId, outageSession.refresh_token), 400);
  await rm(blocker, { recursive: true });
  await expect(admin('revoke', { identity: outage.identity }), 200);
  assert.equal(JSON.parse(await readFile(join(stateDir, 'gateway-state.json'), 'utf8')).identities[outage.identity].enabled, false);
  assert.equal(await recoveredLogs(2), 2);
  const stateLines = stdout.split(/\r?\n/).filter((line) => line.includes('"action":"state"')).map(JSON.parse);
  assert.ok(stateLines.filter((line) => line.reason === 'save_failed').length >= 4);
  assert.ok(stateLines.every((line) => Object.keys(line).join() === 'ts,action,reason' &&
    ['save_failed', 'save_recovered'].includes(line.reason)));
  pass('a storage outage blocks enrollment, code exchange and refresh until state is durable, and keeps revocation in force');

  const rateIp = { 'X-Real-IP': '192.0.2.77' };
  for (let i = 0; i < 10; i++) await expect(exchange(clientId, code, {}, rateIp), 400);
  const limited = await expect(exchange(clientId, code, {}, rateIp), 429);
  assert.ok(Number(limited.headers.get('retry-after')) > 0);
  await expect(exchange(clientId, code, {}, { 'X-Real-IP': '192.0.2.78' }), 400);
  const issuedBeforeRestart = await signIn(clientId, duet2.identity);
  await stopGateway();
  await startGateway(1);
  await expect(rpc(fresh.access_token, 'ping'), 200);
  await expect(exchange(clientId, code), 400);
  await expect(exchange(clientId, issuedBeforeRestart), 400);
  const afterRestart = await (await expect(refresh(clientId, fresh.refresh_token), 200)).json();
  assert.equal(afterRestart.expires_in, 1);
  await expect(rpc(afterRestart.access_token, 'ping'), 200);
  await sleep(1100);
  const expired = await expect(rpc(afterRestart.access_token, 'ping'), 401);
  assert.match(expired.headers.get('www-authenticate'), /error="invalid_token"/);
  pass('per-IP throttling, state and refresh survive restart, old codes rejected after restart, and access expiry');

  const stateFile = await readFile(join(stateDir, 'gateway-state.json'), 'utf8');
  assert.equal(JSON.parse(stateFile).v, 1);
  assert.equal(stateFile.includes('fbk_'), false);

  await stopGateway();
  await startGateway(60, 43, { FLEET_MCP_REFRESH_IDLE_S: '2' });
  await expect(rpc(fresh.access_token, 'ping'), 401);
  await expect(refresh(clientId, afterRestart.refresh_token), 400);
  await expect(authorizeGet(clientId), 400);
  await expect(admin('revoke', { identity: duet2.identity }), 200);
  const duet3 = await enroll('joric-duet', ['mo']);
  const rotatedClient = (await (await expect(register(), 201)).json()).client_id;
  const rotated2 = await credentialFor(rotatedClient, duet3.identity);
  await expect(rpc(rotated2.access_token, 'ping'), 200);
  assert.equal(toolData(await rpcResult(tool(rotated2.access_token, 'whoami'))).lane, 'joric-duet');
  pass('secret rotation revokes old tokens, refresh tokens and client IDs, and permits re-enrollment and fresh sign-in');

  const famA = await credentialFor(rotatedClient, duet3.identity);
  const famB = await credentialFor(rotatedClient, duet3.identity);
  const a1 = await (await expect(refresh(rotatedClient, famA.refresh_token), 200)).json();
  await sleep(1500);
  const a2 = await (await expect(refresh(rotatedClient, a1.refresh_token), 200)).json();
  await sleep(1000);
  const idleChallenge = await expect(rpc(famB.access_token, 'ping'), 401);
  assert.match(idleChallenge.headers.get('www-authenticate'), /error="invalid_token"/);
  await expect(rpc(a2.access_token, 'ping'), 200);
  assert.deepEqual(await (await expect(refresh(rotatedClient, famA.refresh_token), 400)).json(), { error: 'invalid_grant' });
  await expect(refresh(rotatedClient, a2.refresh_token), 400);
  await expect(rpc(a2.access_token, 'ping'), 401);
  pass('idle family deadline ends access tokens, and a superseded refresh token past its idle window still ends the family');

  await stopGateway();
  for (const marker of [...markers, ...secrets, code, issuedBeforeRestart, token, credential.refresh_token, family.refresh_token,
    rotated.refresh_token, fresh.access_token, fresh.refresh_token, rotated2.access_token, goodAdmin.slice(7)]) {
    assert.equal(stdout.includes(marker) || stderr.includes(marker), false, 'sensitive data appeared in gateway logs');
  }
  assert.equal(stdout.includes('fbk_') || stderr.includes('fbk_'), false);
  assert.equal(stderr, '');
  const audits = auditLines();
  assert.equal(audits.length, requests);
  assert.ok(audits.some((audit) => audit.lane === 'joric-duet' && audit.identity === duet.identity && audit.action === 'send' && audit.status === 200));
  assert.ok(audits.some((audit) => audit.action === 'admin:enroll' && audit.status === 201));
  assert.ok(audits.every((audit) => Number.isFinite(Date.parse(audit.ts)) && typeof audit.action === 'string' && Number.isInteger(audit.status)));
  pass('one sanitized audit entry per request');
} finally {
  whoamiGate.promise = null;
  whoamiGate.release?.();
  readGate.promise = null;
  readGate.release?.();
  await stopGateway();
  await new Promise((resolve) => bus.close(resolve));
  await rm(stateDir, { recursive: true, force: true });
}

console.log(`PASS ${checks} Fleet MCP gateway checks`);
