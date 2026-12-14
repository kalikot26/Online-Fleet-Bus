import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { once } from 'node:events';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

// Real server.mjs + real gateway on loopback, temp dirs, throwaway in-memory keys.
const exec = promisify(execFile);
const testDir = dirname(fileURLToPath(import.meta.url));
const busFile = join(testDir, '..', 'server.mjs');
const gatewayFile = join(testDir, '..', 'mcp-gateway.mjs');
const childEnv = process.platform === 'win32' ? { SystemRoot: process.env.SystemRoot } : {};
const host = '127.0.0.1';
const redirectUri = 'https://chatgpt.example/connector/callback';
const verifier = randomBytes(32).toString('base64url');
const challenge = createHash('sha256').update(verifier).digest('base64url');
// Fixed leading bytes put '+' and '/' in the standard encoding, so the URL-safe form of this key differs from it.
const webhookKey = Buffer.concat([Buffer.from([0xfb, 0xef, 0xbe, 0xff, 0xff, 0xff]), randomBytes(26)]);
const webhookSecret = `whsec_${webhookKey.toString('base64')}`;
const rotatedSecret = `whsec_${randomBytes(32).toString('base64')}`;
const subject = 'Proof private subject marker';
const body = 'Proof private body marker';
const key = () => `fbk_${randomBytes(32).toString('base64url')}`;
const keys = { mo: key(), kalidot: key(), cybernest: key(), 'omnibuzz-mo': key(), 'main-a': key() };
const digest = (value) => createHash('sha256').update(value).digest('hex');
const temp = await mkdtemp(join(tmpdir(), 'fleet-plugin-proofs-'));
const dataDir = join(temp, 'bus');
const stateDir = join(temp, 'gateway');
const keysFile = join(temp, 'keys.json');
const secretFile = join(temp, 'token-secret');
const children = new Map();
const outputs = { gateway: '', bus: '' };
const enrolled = [];
const receiver = { arrivals: [], attempts: [], unique: new Set(), verifications: 0, rejected: 0, fail: null, hold: null };
let proofs = 0;
let ipCounter = 0;
let busPort;
let gatewayPort;
let hookUrl;

function proof(name) {
  console.log(`ok ${++proofs} - proof: ${name}`);
}

async function freePort() {
  const probe = createServer();
  await new Promise((resolve, reject) => probe.once('error', reject).listen(0, host, resolve));
  const { port } = probe.address();
  await new Promise((resolve) => probe.close(resolve));
  return port;
}

async function until(check, label, timeout = 8000) {
  const deadline = Date.now() + timeout;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}`);
    await sleep(50);
  }
}

async function start(name, args, env, ready) {
  const child = spawn(process.execPath, args, { env: { ...childEnv, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  const closed = once(child, 'close');
  children.set(name, { child, closed });
  child.stderr.on('data', (chunk) => { outputs[name] += chunk; });
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`${name} startup timed out`)), 8000);
    closed.then(([code]) => { clearTimeout(timer); reject(new Error(`${name} exited (${code}): ${outputs[name]}`)); });
    child.stdout.on('data', (chunk) => {
      outputs[name] += chunk;
      if (ready.test(outputs[name])) {
        clearTimeout(timer);
        resolve();
      }
    });
  });
}

async function stop(name) {
  const entry = children.get(name);
  if (!entry) return;
  children.delete(name);
  entry.child.kill();
  await entry.closed;
}

const startGateway = () => {
  outputs.gateway = outputs.gateway.replace(/fleet-mcp listening/g, 'fleet-mcp listened');
  const script = `import { readFileSync } from 'node:fs'; import { serve } from ${JSON.stringify(pathToFileURL(gatewayFile).href)};
await serve(readFileSync(${JSON.stringify(secretFile)}), ${gatewayPort}, { allowLoopbackCallbacks: true, retryDelaysMs: [0, 200, 400] });`;
  return start('gateway', ['--input-type=module', '--eval', script], {
    FLEET_BUS_UPSTREAM: `http://${host}:${busPort}`, FLEET_MCP_STATE: stateDir, FLEET_MCP_EVENT_POLL_S: '1',
    FLEET_MCP_REFRESH_IDLE_S: '7200',
  }, /fleet-mcp listening/);
};

async function startBus(digests) {
  outputs.bus = outputs.bus.replace(/fleet-bus listening/g, 'fleet-bus listened');
  const participant = (lane, sha256, policy = {}) => ({ lane, name: lane, sha256, ...policy });
  await writeFile(keysFile, JSON.stringify({ participants: [
    participant('mo', digest(keys.mo)),
    participant('kalidot', digest(keys.kalidot)),
    participant('kalidot-cloud', digests['kalidot-cloud'], { seeOnly: true, sendTo: ['mo'], topics: ['work'], canAuthorize: false }),
    participant('joric-duet', digests['joric-duet'], { sendTo: ['mo'], canAuthorize: false }),
    participant('cybernest', digest(keys.cybernest), { seeOnly: true, sendTo: ['omnibuzz-mo'], topics: ['work', 'fixes'], canAuthorize: false }),
    participant('omnibuzz-mo', digest(keys['omnibuzz-mo'])),
    participant('main-a', digest(keys['main-a'])),
  ] }));
  return start('bus', [busFile], {
    FLEET_BUS_PORT: String(busPort), FLEET_BUS_DATA: dataDir, FLEET_BUS_KEYS_FILE: keysFile,
    FLEET_BUS_REQ_PER_MIN: '600', FLEET_BUS_SEND_PER_MIN: '200',
  }, /fleet-bus listening/);
}

async function cli(...args) {
  const { stdout } = await exec(process.execPath, [gatewayFile, 'admin', ...args], {
    env: { ...childEnv, FLEET_MCP_SECRET_FILE: secretFile, FLEET_MCP_PORT: String(gatewayPort) }, timeout: 10_000,
  });
  const result = JSON.parse(stdout);
  enrolled.push(stdout);
  return result;
}

async function busCall(lane, action, payload) {
  const query = action === 'read' ? `?id=${payload.id}` : '';
  const response = await fetch(`http://${host}:${busPort}/fleet-bus/v1/${action}${query}`, {
    method: payload && action !== 'read' ? 'POST' : 'GET',
    headers: { Authorization: `Bearer ${keys[lane]}`, ...(payload && action !== 'read' ? { 'Content-Type': 'application/json' } : {}) },
    body: payload && action !== 'read' ? JSON.stringify(payload) : undefined,
  });
  return { status: response.status, data: await response.json() };
}

const mail = (from, to, fields = {}) => busCall(from, 'send', { to, topic: 'work', subject, body, ...fields });
async function sent(from, to, fields) {
  const result = await mail(from, to, fields);
  assert.equal(result.status, 200, JSON.stringify(result.data));
  return result.data.ids[0];
}

function gateway(path, init = {}) {
  return fetch(`http://${host}:${gatewayPort}${path}`, { redirect: 'manual', signal: AbortSignal.timeout(15_000), ...init,
    headers: { 'X-Real-IP': `198.51.100.${++ipCounter % 250}`, ...init.headers } });
}
const form = (path, fields) => gateway(path, { method: 'POST', body: new URLSearchParams(fields),
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' } });

async function signIn(identity) {
  const registered = await gateway('/fleet-mcp/register', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ redirect_uris: [redirectUri], token_endpoint_auth_method: 'none' }) });
  assert.equal(registered.status, 201);
  const clientId = (await registered.json()).client_id;
  const page = await (await gateway(`/fleet-mcp/authorize?${new URLSearchParams({ client_id: clientId, redirect_uri: redirectUri,
    response_type: 'code', code_challenge: challenge, code_challenge_method: 'S256', state: 'proof' })}`)).text();
  const pairing = /<strong>([A-Z2-9]{4}-[A-Z2-9]{4})<\/strong>/.exec(page)[1];
  const handle = /name="request" value="([^"]+)"/.exec(page)[1];
  assert.equal((await form('/fleet-mcp/authorize', { request: handle })).status, 200);
  assert.ok((await cli('pending')).pending.some((entry) => entry.pairing === pairing && entry.origin === 'https://chatgpt.example'));
  assert.deepEqual(await cli('approve', '--pairing', pairing, '--identity', identity),
    { identity, lane: identity.split('.')[0], origin: 'https://chatgpt.example' });
  const callback = await form('/fleet-mcp/authorize', { request: handle });
  assert.equal(callback.status, 303);
  const code = new URL(callback.headers.get('location')).searchParams.get('code');
  const token = await form('/fleet-mcp/token', { grant_type: 'authorization_code', client_id: clientId, code,
    redirect_uri: redirectUri, code_verifier: verifier });
  assert.equal(token.status, 200);
  return { clientId, ...(await token.json()) };
}

const refresh = (session) => form('/fleet-mcp/token', { grant_type: 'refresh_token', client_id: session.clientId,
  refresh_token: session.refresh_token });

function rpc(session, method, params) {
  return gateway('/fleet-mcp/mcp', { method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }), headers: {
    'Content-Type': 'application/json', 'MCP-Protocol-Version': '2025-11-25', Authorization: `Bearer ${session.access_token}`,
  } });
}

async function call(session, name, args = {}) {
  const response = await rpc(session, 'tools/call', { name, arguments: args });
  assert.equal(response.status, 200);
  const { result } = await response.json();
  return { isError: result.isError === true, data: JSON.parse(result.content[0].text) };
}

async function auditLines() {
  const files = (await readdir(dataDir)).filter((file) => file.startsWith('audit-'));
  const text = (await Promise.all(files.map((file) => readFile(join(dataDir, file), 'utf8')))).join('');
  return text.split('\n').filter(Boolean).map((line) => JSON.parse(line));
}

function verifySignature(headers, raw) {
  const { 'webhook-id': id, 'webhook-timestamp': ts, 'webhook-signature': signatures } = headers;
  if (!id || !/^\d+$/.test(ts ?? '') || !signatures) return 401;
  if (Math.abs(Date.now() / 1000 - Number(ts)) > 300) return 400;
  const expected = createHmac('sha256', webhookKey).update(`${id}.${ts}.${raw}`).digest();
  return signatures.split(' ').some((entry) => {
    const actual = Buffer.from(entry.slice(3), 'base64');
    return entry.startsWith('v1,') && actual.length === expected.length && timingSafeEqual(actual, expected);
  }) ? 0 : 401;
}

// Standard Webhooks receiver: rejects bad signatures and stale timestamps, dedupes on webhook-id.
const hook = http.createServer(async (req, res) => {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString('utf8');
  const reply = (status, data = {}) => res.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(data));
  // Every arrival is recorded before validation, so a proof can assert that nothing reached the receiver at all.
  receiver.arrivals.push({ raw, headers: { ...req.headers } });
  const refused = verifySignature(req.headers, raw);
  if (refused) {
    receiver.rejected++;
    return reply(refused);
  }
  const payload = JSON.parse(raw);
  if (payload.type === 'verification') {
    receiver.verifications++;
    return reply(200, { challenge: payload.challenge });
  }
  const id = req.headers['webhook-id'];
  const attempt = { id, raw, payload, headers: { ...req.headers }, status: 200 };
  receiver.attempts.push(attempt);
  // Faults target a message id, never arrival order; an armed fault waits until the test knows its id.
  const { fail, hold } = receiver;
  if (fail || hold) await until(() => fail?.id !== undefined || hold?.id !== undefined, 'fault target id');
  if (fail && !fail.done && payload.data?.id === fail.id) {
    fail.done = true;
    attempt.status = 500;
    return reply(500);
  }
  if (hold && !hold.used && payload.data?.id === hold.id) {
    hold.used = true;
    attempt.status = 'held';
    await hold.gate;
    attempt.status = 410;
    return reply(410);
  }
  receiver.unique.add(id);
  reply(200);
});

const gatewayState = async () => JSON.parse(await readFile(join(stateDir, 'gateway-state.json'), 'utf8'));
const eventsFor = (msgId) => receiver.attempts.filter((attempt) => attempt.payload.data?.id === msgId);
const kalidotRequests = async () => (await auditLines()).filter((line) => line.lane === 'kalidot').length;

try {
  await mkdir(dataDir);
  await writeFile(secretFile, randomBytes(32));
  [busPort, gatewayPort] = [await freePort(), await freePort()];
  hook.listen(0, host);
  await once(hook, 'listening');
  hookUrl = `http://${host}:${hook.address().port}/fleet-hook`;

  await startGateway();
  const cloudEnroll = await cli('enroll', '--lane', 'kalidot-cloud', '--peers', 'mo');
  const duetEnroll = await cli('enroll', '--lane', 'joric-duet', '--peers', 'mo');
  await startBus({ 'kalidot-cloud': cloudEnroll.digest, 'joric-duet': duetEnroll.digest });
  let cloud = await signIn(cloudEnroll.identity);
  const duet = await signIn(duetEnroll.identity);
  assert.deepEqual((await call(cloud, 'whoami')).data, { lane: 'kalidot-cloud', identity: cloudEnroll.identity, peers: ['mo'] });

  // P1
  const onDemand = async () => {
    const msgId = await sent('mo', 'kalidot-cloud');
    const polled = await call(cloud, 'poll');
    assert.equal(polled.isError, false);
    assert.ok(polled.data.messages.some((msg) => msg.id === msgId && msg.from === 'mo'));
    const read = await call(cloud, 'read', { id: msgId });
    assert.equal(read.data.message.subject, subject);
    assert.equal(read.data.message.body, body);
    return msgId;
  };
  assert.deepEqual((await call(cloud, 'done', { id: await onDemand() })).data, { ok: true });
  proof('P1 on-demand read: mo mail to kalidot-cloud is listed and read through the connector');

  // P2
  const subscribed = await rpc(cloud, 'events/subscribe', { name: 'fleet.mail', arguments: {}, ttlMs: null,
    delivery: { mode: 'webhook', url: hookUrl, secret: webhookSecret } });
  assert.equal(subscribed.status, 200);
  const subscription = (await subscribed.json()).result;
  assert.match(subscription.id, /^sub_[A-Za-z0-9_-]{32}$/);
  // ttlMs null asks for 7 days; the grant family's 2 h idle deadline caps it, and refreshBefore is the stored expiry.
  const grantedRow = (await gatewayState()).subscriptions[subscription.id];
  assert.equal(subscription.refreshBefore, new Date(grantedRow.expires).toISOString());
  assert.equal(grantedRow.expires, (await gatewayState()).grants[grantedRow.fam].idleUntil);
  assert.ok(grantedRow.expires - Date.now() < 2 * 3600_000 + 1000);
  assert.deepEqual([subscription.cursor, subscription.truncated], [null, false]);
  assert.equal(receiver.verifications, 1);
  const eventWake = async () => {
    const msgId = await sent('mo', 'kalidot-cloud');
    const [event] = await until(() => eventsFor(msgId).length && eventsFor(msgId), 'fleet.mail event');
    assert.equal(event.headers['x-mcp-subscription-id'], subscription.id);
    assert.equal(event.id, event.payload.eventId);
    assert.deepEqual(Object.keys(event.payload).sort(), ['cursor', 'data', 'eventId', 'name', 'timestamp']);
    assert.deepEqual(event.payload.data, { id: msgId });
    assert.equal(event.payload.name, 'fleet.mail');
    assert.equal(event.payload.cursor, null);
    for (const leak of [subject, body, '"from"', '"subject"', '"body"', '"mo"']) assert.equal(event.raw.includes(leak), false);
    const read = await call(cloud, 'read', { id: msgId });
    assert.equal(read.data.message.id, msgId);
    return msgId;
  };
  await call(cloud, 'done', { id: await eventWake() });
  proof('P2 event wake: verified webhook gets a signed fleet.mail event carrying only {id}, then the connector reads it');

  // P3
  assert.equal(await kalidotRequests(), 0);
  assert.ok((await auditLines()).some((line) => line.lane === 'kalidot-cloud'));
  assert.equal('kalidot-cloud' in keys || 'joric-duet' in keys, false);
  for (const text of [...enrolled, await readFile(keysFile, 'utf8'), await readFile(join(stateDir, 'gateway-state.json'), 'utf8'),
    outputs.gateway]) assert.equal(text.includes('fbk_'), false);
  await call(cloud, 'done', { id: await onDemand() });
  const resubscribed = await (await rpc(cloud, 'events/subscribe', { name: 'fleet.mail', arguments: {},
    delivery: { mode: 'webhook', url: hookUrl, secret: rotatedSecret } })).json();
  assert.equal(resubscribed.result.id, subscription.id);
  const dualSigned = await eventWake();
  assert.equal(eventsFor(dualSigned)[0].headers['webhook-signature'].split(' ').length, 2);
  await call(cloud, 'done', { id: dualSigned });
  assert.equal(await kalidotRequests(), 0);
  proof('P3 Windows client and Dot shell disconnected: zero kalidot bus requests, no copy of the cloud key, both paths work');

  // P4
  const taskId = (await call(cloud, 'send', { to: 'mo', topic: 'work', subject: 'Proof task', body: 'Proof work request' })).data.ids[0];
  const inbound = await until(async () => (await busCall('mo', 'poll')).data.messages.find((msg) => msg.id === taskId), 'task at mo');
  assert.equal(inbound.from, 'kalidot-cloud');
  assert.equal((await busCall('mo', 'ack', { id: taskId, body: 'Receipt: working on it' })).status, 200);
  const reportId = await sent('mo', 'kalidot-cloud', { type: 'report', subject: 'Proof report', body: 'Proof result', reply_to: taskId });
  const replies = await until(async () => {
    const messages = (await call(cloud, 'poll')).data.messages.filter((msg) => msg.reply_to === taskId);
    return messages.length === 2 && messages;
  }, 'ack and report');
  assert.deepEqual(replies.map((msg) => msg.type).sort(), ['ack', 'report']);
  assert.ok(replies.some((msg) => msg.id === reportId));
  await until(() => replies.every((msg) => eventsFor(msg.id).length), 'wake events for ack and report');
  for (const msg of replies) assert.deepEqual((await call(cloud, 'done', { id: msg.id })).data, { ok: true });
  assert.deepEqual((await call(cloud, 'poll')).data.messages, []);
  assert.equal(await kalidotRequests(), 0);
  proof('P4 paired reply round trip: task to mo, receipt and report wake the connector, both closed, inbox empty');

  // P5
  const foreign = [await sent('mo', 'main-a'), await sent('omnibuzz-mo', 'cybernest')];
  for (const msgId of foreign) {
    for (const name of ['read', 'ack', 'done']) {
      const denied = await call(cloud, name, { id: msgId });
      assert.equal(denied.isError, true);
      assert.deepEqual(denied.data, { status: 404, error: 'not found' });
    }
  }
  const cloudMail = await sent('mo', 'kalidot-cloud');
  for (const name of ['read', 'ack', 'done']) assert.deepEqual((await call(duet, name, { id: cloudMail })).data, { status: 404, error: 'not found' });
  assert.equal((await call(cloud, 'read', { id: cloudMail })).data.message.id, cloudMail);
  await call(cloud, 'done', { id: cloudMail });
  proof("P5 other lane's inbox denied: cloud cannot touch main-a or cybernest mail, joric-duet cannot touch cloud mail");

  // P6
  const distinctIds = (msgId) => new Set(eventsFor(msgId).map((attempt) => attempt.id));
  receiver.fail = { id: undefined, done: false };
  const replayed = await sent('mo', 'kalidot-cloud');
  receiver.fail.id = replayed;
  const retried = await until(() => eventsFor(replayed).length >= 2 && eventsFor(replayed), 'retried event');
  assert.deepEqual(retried.map((attempt) => attempt.status), [500, 200]);
  const targetEvent = retried[0].id;
  assert.deepEqual([...distinctIds(replayed)], [targetEvent]);
  assert.ok(receiver.unique.has(targetEvent));
  await stop('gateway');
  await startGateway();
  const redelivered = await until(() => eventsFor(replayed).length >= 3 && eventsFor(replayed), 'redelivery after restart');
  assert.equal(redelivered[2].payload.eventId, targetEvent);
  assert.deepEqual([...distinctIds(replayed)], [targetEvent]);
  const captured = retried[1];
  const resend = (headers, raw = captured.raw) => fetch(hookUrl, { method: 'POST', body: raw, headers: {
    'Content-Type': 'application/json', ...headers } });
  const original = ['webhook-id', 'webhook-timestamp', 'webhook-signature'].map((name) => [name, captured.headers[name]]);
  assert.equal((await resend(Object.fromEntries(original))).status, 200);
  assert.deepEqual([...distinctIds(replayed)], [targetEvent]);
  const staleTs = String(Math.floor(Date.now() / 1000) - 400);
  const staleSig = `v1,${createHmac('sha256', webhookKey).update(`${captured.id}.${staleTs}.${captured.raw}`).digest('base64')}`;
  const rejectedBefore = receiver.rejected;
  assert.equal((await resend({ 'webhook-id': captured.id, 'webhook-timestamp': staleTs, 'webhook-signature': staleSig })).status, 400);
  assert.equal((await resend(Object.fromEntries(original), captured.raw.replace('fleet.mail', 'fleet.mall'))).status, 401);
  assert.equal(receiver.rejected, rejectedBefore + 2);
  await call(cloud, 'done', { id: replayed });
  receiver.fail = null;

  const target = { name: 'fleet.mail', arguments: {}, delivery: { mode: 'webhook', url: hookUrl } };
  const subscribeAs = async (session) => (await (await rpc(session, 'events/subscribe', { ...target,
    delivery: { ...target.delivery, secret: webhookSecret } })).json()).result;
  const readState = async () => JSON.parse(await readFile(join(stateDir, 'gateway-state.json'), 'utf8'));
  const holdNext = () => {
    let open;
    receiver.hold = { id: undefined, used: false, gate: new Promise((resolve) => { open = resolve; }) };
    return open;
  };
  // Unsubscribe + resubscribe while an attempt is in flight: the new row schedules its own delivery,
  // and the old attempt's 410 does not drop it.
  let openGate = holdNext();
  const held = await sent('mo', 'kalidot-cloud');
  receiver.hold.id = held;
  await until(() => receiver.hold.used, 'held delivery');
  const ridBefore = (await readState()).subscriptions[subscription.id].rid;
  assert.deepEqual((await (await rpc(cloud, 'events/unsubscribe', target)).json()).result, {});
  assert.equal((await subscribeAs(cloud)).id, subscription.id);
  assert.notEqual((await readState()).subscriptions[subscription.id].rid, ridBefore);
  await until(() => eventsFor(held).some((attempt) => attempt.status === 200), 'successor row delivery while the old attempt is held');
  openGate();
  await until(() => eventsFor(held).some((attempt) => attempt.status === 410), 'stale 410');
  const afterGone = await sent('mo', 'kalidot-cloud');
  await until(() => eventsFor(afterGone).length, 'event after stale 410');
  // A renewal between an attempt's start and its 410 keeps the row, and every renewal reseals the secret.
  openGate = holdNext();
  const renewHeld = await sent('mo', 'kalidot-cloud');
  receiver.hold.id = renewHeld;
  await until(() => receiver.hold.used, 'held delivery before renewal');
  const rowBefore = (await readState()).subscriptions[subscription.id];
  assert.equal((await subscribeAs(cloud)).id, subscription.id);
  const rowAfter = (await readState()).subscriptions[subscription.id];
  assert.deepEqual([rowAfter.rid, rowAfter.rev], [rowBefore.rid, rowBefore.rev + 1]);
  assert.notEqual(rowAfter.secret, rowBefore.secret);
  openGate();
  await until(() => eventsFor(renewHeld).some((attempt) => attempt.status === 410), '410 after renewal');
  receiver.hold = null;
  // The kept row re-sends that message under its renewed config, with the same eventId.
  const resent = await until(() => eventsFor(renewHeld).find((attempt) => attempt.status === 200), 'resend after renewal 410');
  assert.equal(resent.id, eventsFor(renewHeld)[0].id);
  const afterRenew = await sent('mo', 'kalidot-cloud');
  await until(() => eventsFor(afterRenew).length, 'event after renewal 410');
  for (const msgId of [held, afterGone, renewHeld, afterRenew]) await call(cloud, 'done', { id: msgId });

  // A second grant family of the same identity has its own row, cannot touch the first, and loses its row when it ends.
  const cloudB = await signIn(cloudEnroll.identity);
  const verificationsBefore = receiver.verifications;
  const subscriptionB = await subscribeAs(cloudB);
  assert.notEqual(subscriptionB.id, subscription.id);
  assert.equal(receiver.verifications, verificationsBefore + 1);
  const cloudSubscriptions = async () => (await cli('list')).identities.find((entry) => entry.identity === cloudEnroll.identity).subscriptions;
  assert.equal(await cloudSubscriptions(), 2);
  assert.deepEqual((await (await rpc(cloudB, 'events/unsubscribe', target)).json()).result, {});
  assert.equal(await cloudSubscriptions(), 1);
  assert.ok((await readState()).subscriptions[subscription.id]);
  assert.equal((await subscribeAs(cloudB)).id, subscriptionB.id);
  const b1 = await (await refresh(cloudB)).json();
  const b2 = await (await refresh({ ...cloudB, ...b1 })).json();
  assert.ok(b2.access_token);
  const replayB = await refresh(cloudB);
  assert.deepEqual([replayB.status, await replayB.json()], [400, { error: 'invalid_grant' }]);
  assert.equal(await cloudSubscriptions(), 1);
  const afterFamilyEnd = await sent('mo', 'kalidot-cloud');
  await until(() => eventsFor(afterFamilyEnd).length, 'event for the surviving row');
  await sleep(1500);
  assert.ok(eventsFor(afterFamilyEnd).every((attempt) => attempt.headers['x-mcp-subscription-id'] === subscription.id));
  await call(cloud, 'done', { id: afterFamilyEnd });

  // Verified callbacks are bounded per family (10) and end with the family.
  const cloudC = await signIn(cloudEnroll.identity);
  const pathTarget = (i) => ({ name: 'fleet.mail', arguments: {}, delivery: { mode: 'webhook', url: `${hookUrl}/v${i}` } });
  for (let i = 0; i < 10; i++) {
    const result = (await (await rpc(cloudC, 'events/subscribe', { ...pathTarget(i),
      delivery: { ...pathTarget(i).delivery, secret: webhookSecret } })).json()).result;
    assert.ok(result.id);
    assert.deepEqual((await (await rpc(cloudC, 'events/unsubscribe', pathTarget(i))).json()).result, {});
  }
  const overCap = await (await rpc(cloudC, 'events/subscribe', { ...pathTarget(10),
    delivery: { ...pathTarget(10).delivery, secret: webhookSecret } })).json();
  assert.deepEqual(overCap.error, { code: -32025, message: 'Resource exhausted', data: { limit: 'verifications', max: 10 } });
  const verifiedBefore = Object.keys((await gatewayState()).verified).length;
  const c1 = await (await refresh(cloudC)).json();
  await (await refresh({ ...cloudC, ...c1 })).json();
  assert.equal((await refresh(cloudC)).status, 400);
  assert.equal(Object.keys((await gatewayState()).verified).length, verifiedBefore - 10);

  // ChatGPT's request shapes: null or omitted arguments, unpadded or URL-safe secrets, a long callback URL.
  const cloudD = await signIn(cloudEnroll.identity);
  const unpadded = webhookSecret.replace(/=+$/, '');
  const urlSafe = `whsec_${webhookKey.toString('base64url')}`;
  assert.notEqual(urlSafe.slice(6), unpadded.slice(6));
  const shapes = [
    { arguments: null, delivery: { mode: 'webhook', url: `${hookUrl}/s0`, secret: unpadded } },
    { delivery: { mode: 'webhook', url: `${hookUrl}/s1`, secret: urlSafe } },
    { arguments: {}, delivery: { mode: 'webhook', url: `${hookUrl}/${'s'.repeat(3000)}`, secret: webhookSecret } },
  ];
  for (const shape of shapes) {
    const verifiedShape = receiver.verifications;
    assert.ok((await (await rpc(cloudD, 'events/subscribe', { name: 'fleet.mail', ...shape })).json()).result?.id);
    assert.equal(receiver.verifications, verifiedShape + 1);
  }
  const rejectedShapes = receiver.rejected;
  const shapeMail = await sent('mo', 'kalidot-cloud');
  await until(() => new Set(eventsFor(shapeMail).map((attempt) => attempt.headers['x-mcp-subscription-id'])).size >= 4,
    'signed delivery to every shape subscription and the original row');
  assert.equal(receiver.rejected, rejectedShapes);
  await call(cloud, 'done', { id: shapeMail });
  for (const shape of shapes) {
    assert.deepEqual((await (await rpc(cloudD, 'events/unsubscribe', { name: 'fleet.mail', delivery: shape.delivery })).json()).result, {});
  }

  // A row whose secret cannot be opened is never delivered unsigned.
  await stop('gateway');
  const saved = await readState();
  const goodSecret = saved.subscriptions[subscription.id].secret;
  saved.subscriptions[subscription.id].secret = 'AAAA';
  await writeFile(join(stateDir, 'gateway-state.json'), JSON.stringify(saved));
  await startGateway();
  const unsigned = await sent('mo', 'kalidot-cloud');
  await until(() => outputs.gateway.includes('"reason":"no_key"'), 'no_key outcome');
  await sleep(1500);
  assert.equal(receiver.arrivals.some((arrival) => arrival.raw.includes(unsigned)), false);
  await stop('gateway');
  saved.subscriptions[subscription.id].secret = goodSecret;
  await writeFile(join(stateDir, 'gateway-state.json'), JSON.stringify(saved));
  await startGateway();
  await until(() => eventsFor(unsigned).length, 'delivery after the secret is restored');
  await call(cloud, 'done', { id: unsigned });
  proof('P6 replayed event deduped per eventId; stale and forged replays refused; subscriptions bound to one grant family and row instance; ChatGPT subscribe shapes verify and deliver signed; no unsigned delivery');

  // P7
  const rotated = await refresh(cloud);
  assert.equal(rotated.status, 200);
  cloud = { ...cloud, ...(await rotated.json()) };
  assert.equal((await call(cloud, 'whoami')).data.identity, cloudEnroll.identity);
  assert.deepEqual(await cli('revoke', '--identity', cloudEnroll.identity), { identity: cloudEnroll.identity, grants: 2, subscriptions: 1 });
  const refusedCall = await rpc(cloud, 'tools/call', { name: 'poll', arguments: {} });
  assert.equal(refusedCall.status, 401);
  assert.match(refusedCall.headers.get('www-authenticate'), /^Bearer resource_metadata=".*", scope="fleet", error="invalid_token"$/);
  const refusedRefresh = await refresh(cloud);
  assert.equal(refusedRefresh.status, 400);
  assert.deepEqual(await refusedRefresh.json(), { error: 'invalid_grant' });
  const refusedSubscribe = await rpc(cloud, 'events/subscribe', { name: 'fleet.mail', arguments: {},
    delivery: { mode: 'webhook', url: hookUrl, secret: webhookSecret } });
  assert.equal(refusedSubscribe.status, 401);
  const attemptsBefore = receiver.attempts.length;
  const afterRevoke = await sent('mo', 'kalidot-cloud');
  await sleep(3500);
  assert.equal(receiver.attempts.length, attemptsBefore);
  assert.equal(eventsFor(afterRevoke).length, 0);
  assert.equal((await call(duet, 'whoami')).data.lane, 'joric-duet');
  const listed = (await cli('list')).identities.find((entry) => entry.identity === cloudEnroll.identity);
  assert.deepEqual([listed.enabled, listed.grants, listed.subscriptions], [false, 0, 0]);
  proof('P7 revoked identity refused: MCP 401, refresh invalid_grant, no subscribe, no deliveries; joric-duet unaffected');

  // P8
  const cloud2Enroll = await cli('enroll', '--lane', 'kalidot-cloud', '--peers', 'mo');
  assert.notEqual(cloud2Enroll.digest, cloudEnroll.digest);
  await stop('bus');
  await startBus({ 'kalidot-cloud': cloud2Enroll.digest, 'joric-duet': duetEnroll.digest });
  const cloud2 = await signIn(cloud2Enroll.identity);
  const sendsBefore = (await auditLines()).filter((line) => line.lane === 'kalidot-cloud' && line.action === 'send').length;
  for (const to of ['cybernest', 'omnibuzz-mo', 'all', 'main-a']) {
    const refused = await call(cloud2, 'send', { to, topic: 'work', subject: 'Proof lock', body: 'Proof lock body' });
    assert.deepEqual(refused, { isError: true, data: { status: 403, error: 'recipient not allowed for this lane' } });
  }
  assert.equal((await auditLines()).filter((line) => line.lane === 'kalidot-cloud' && line.action === 'send').length, sendsBefore);
  const wrongTopic = await call(cloud2, 'send', { to: 'mo', topic: 'deployment', subject: 'Proof topic', body: 'Proof topic body' });
  assert.deepEqual(wrongTopic, { isError: true, data: { status: 403, error: 'topic not allowed for this lane' } });
  assert.ok((await auditLines()).some((line) => line.lane === 'kalidot-cloud' && line.reason === 'topic-not-allowed'));
  assert.deepEqual((await busCall('cybernest', 'whoami')).data.lanes, ['cybernest', 'omnibuzz-mo']);
  assert.deepEqual((await busCall('cybernest', 'lanes')).data.lanes.map((lane) => lane.lane), ['cybernest', 'omnibuzz-mo']);
  assert.equal((await mail('cybernest', 'mo')).status, 403);
  assert.equal((await mail('mo', 'cybernest')).status, 403);
  const toCybernest = await sent('omnibuzz-mo', 'cybernest', { subject: 'Proof omnibuzz task' });
  const cyberInbox = (await busCall('cybernest', 'poll')).data.messages;
  assert.ok(cyberInbox.some((msg) => msg.id === toCybernest));
  assert.ok(cyberInbox.every((msg) => msg.from === 'omnibuzz-mo'));
  const reply = await sent('cybernest', 'omnibuzz-mo', { topic: 'fixes', subject: 'Proof cybernest reply', reply_to: toCybernest });
  assert.ok((await busCall('omnibuzz-mo', 'poll')).data.messages.some((msg) => msg.id === reply && msg.reply_to === toCybernest));
  assert.equal(await kalidotRequests(), 0);
  proof('P8 lock enforced, cybernest untouched: gateway peer lock, bus topic lock behind it, cybernest pair unchanged');

  for (const leak of [webhookSecret, rotatedSecret, hookUrl, subject, body, 'fbk_', cloud.access_token, cloud.refresh_token, duet.access_token]) {
    assert.equal(outputs.gateway.includes(leak), false, 'sensitive data appeared in gateway output');
  }
  assert.ok(outputs.gateway.includes('"action":"event"'));
} finally {
  for (const name of [...children.keys()]) await stop(name);
  await new Promise((resolve) => hook.close(resolve));
  await rm(temp, { recursive: true, force: true });
}

console.log(`PASS ${proofs} plugin proofs`);
