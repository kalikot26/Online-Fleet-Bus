import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { appendFile, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import { createServer } from 'node:net';
import { dirname, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const testDir = dirname(fileURLToPath(import.meta.url));
const server = join(testDir, '..', 'server.mjs');
const client = join(testDir, '..', 'fleet-remote.mjs');
const lanes = ['mo', 'main-a', 'kalidot', 'outside'];
const keys = Object.fromEntries(lanes.map((lane) => [lane, `fbk_${randomBytes(32).toString('base64url')}`]));
const participants = lanes.map((lane) => ({
  lane, name: lane.toUpperCase(), sha256: createHash('sha256').update(keys[lane]).digest('hex'),
}));
const outside = participants.find(({ lane }) => lane === 'outside');
Object.assign(outside, { sendTo: ['mo'], topics: ['work', 'fixes'], canAuthorize: false, seeOnly: true });
const markerSubject = 'Private self-check subject marker';
const markerBody = 'Private self-check body marker';
const sendBody = { to: 'main-a', topic: 'work', subject: markerSubject, body: markerBody };
let checks = 0;
let child;
let closed;
let base;
let stdout = '';

function pass(description) {
  console.log(`ok ${++checks} - ${description}`);
}

async function freePort() {
  const probe = createServer();
  await new Promise((resolve, reject) => probe.once('error', reject).listen(0, '127.0.0.1', resolve));
  const { port } = probe.address();
  await new Promise((resolve, reject) => probe.close((error) => error ? reject(error) : resolve()));
  return port;
}

async function request(endpoint, { lane, key = keys[lane], body, raw, ip, method, contentType, signal } = {}) {
  const headers = {};
  if (key) headers.Authorization = `Bearer ${key}`;
  if (ip) headers['X-Real-IP'] = ip;
  if (body !== undefined || raw !== undefined) headers['Content-Type'] = contentType ?? 'application/json';
  const response = await fetch(base + endpoint, {
    method: method ?? (body === undefined && raw === undefined ? 'GET' : 'POST'),
    body: raw ?? (body === undefined ? undefined : JSON.stringify(body)),
    headers, signal: signal ?? AbortSignal.timeout(9000),
  });
  assert.equal(response.headers.get('Content-Type'), 'application/json; charset=utf-8');
  assert.equal(response.headers.get('Cache-Control'), 'no-store');
  assert.equal(response.headers.get('X-Content-Type-Options'), 'nosniff');
  return { status: response.status, headers: response.headers, data: await response.json() };
}

const api = (endpoint, options) => request(`/v1/${endpoint}`, options);

async function expectStatus(response, status) {
  const result = await response;
  assert.equal(result.status, status, `expected HTTP ${status}`);
  assert.equal(result.data.ok, status < 400);
  return result;
}

const send = (lane, fields = {}) => api('send', { lane, body: { ...sendBody, ...fields } });
const poll = async (lane) => (await expectStatus(api('poll', { lane }), 200)).data.messages;
const done = (lane, id) => expectStatus(api('done', { lane, body: { id } }), 200);

function runCli(env, ...args) {
  return exec(process.execPath, [client, ...args], {
    env: { ...process.env, ...env }, timeout: 10_000,
  });
}

function cli(lane, ...args) {
  return runCli({ FLEET_REMOTE_URL: base, FLEET_REMOTE_KEY: keys[lane] ?? 'wrong-key' }, ...args);
}

async function readAudit(dir) {
  const files = (await readdir(dir)).filter((file) => file.startsWith('audit-'));
  return (await Promise.all(files.map((file) => readFile(join(dir, file), 'utf8')))).join('');
}

async function start(env) {
  let stderr = '';
  child = spawn(process.execPath, [server], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  closed = new Promise((resolve) => child.once('close', resolve));
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('server startup timed out')), 8000);
    child.on('error', (error) => { clearTimeout(timeout); reject(error); });
    closed.then((code) => { clearTimeout(timeout); reject(new Error(`server exited (${code})\n${stderr}`)); });
    stdout = '';
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
      const startup = /fleet-bus listening on 127\.0\.0\.1:\d+ \(\d+ participants, (\d+) messages loaded\)/.exec(stdout);
      if (!startup) return;
      clearTimeout(timeout);
      resolve(Number(startup[1]));
    });
  });
}

async function stop() {
  if (!child) return;
  child.kill();
  await closed;
  child = undefined;
}

const temp = await mkdtemp(join(testDir, '.selfcheck-'));
try {
  const dataDir = join(temp, 'data');
  const keysFile = join(temp, 'keys.json');
  await mkdir(dataDir);
  const port = await freePort();
  base = `http://127.0.0.1:${port}/fleet-bus`;
  const env = {
    ...process.env, CREDENTIALS_DIRECTORY: '', STATE_DIRECTORY: '',
    FLEET_BUS_PORT: String(port), FLEET_BUS_DATA: dataDir, FLEET_BUS_KEYS_FILE: keysFile,
    FLEET_BUS_SEND_PER_MIN: '5', FLEET_BUS_REQ_PER_MIN: '1000', FLEET_BUS_RETENTION_DAYS: '30',
  };
  for (const [description, invalid] of [
    ['unknown topic', { topics: ['work', 'unknown'] }],
    ['unknown recipient', { sendTo: ['missing'] }],
    ['self recipient', { sendTo: ['outside'] }],
    ['string canAuthorize', { canAuthorize: 'false' }],
    ['string seeOnly', { seeOnly: 'true' }],
    ['seeOnly lane named all', { lane: 'all' }],
    ['non-array topics', { topics: null }],
    ['non-array sendTo', { sendTo: 'mo' }],
    ['invalid lane name', { sendTo: ['Bad Lane'] }],
  ]) {
    const invalidParticipants = participants.map((entry) => entry === outside ? { ...entry, ...invalid } : entry);
    await writeFile(keysFile, JSON.stringify({ participants: invalidParticipants }), { mode: 0o600 });
    await assert.rejects(exec(process.execPath, [server], { env, timeout: 8000 }), {
      code: 1, stderr: /^fleet-bus: invalid participant (policy|recipient) in keys file\s*$/,
    });
    pass(`startup rejects ${description}`);
  }
  // A legacy lane named "all" can still start, but cannot be addressed as a direct partner.
  const legacy = participants.map((entry) => entry.lane === 'kalidot' ? { ...entry, lane: 'all' } : entry);
  await writeFile(keysFile, JSON.stringify({ participants: legacy }));
  await start(env);
  await stop();
  const reservedPeer = legacy.map((entry) => entry === outside ? { ...entry, sendTo: ['all'] } : entry);
  await writeFile(keysFile, JSON.stringify({ participants: reservedPeer }));
  await assert.rejects(exec(process.execPath, [server], { env, timeout: 8000 }), {
    code: 1, stderr: /^fleet-bus: invalid participant policy in keys file\s*$/,
  });
  pass('legacy lane named all can start but cannot be a seeOnly partner');
  await writeFile(keysFile, JSON.stringify({ participants }), { mode: 0o600 });
  await start(env);

  assert.deepEqual((await expectStatus(request('/health'), 200)).data, { ok: true });
  await expectStatus(request('/health', { method: 'POST' }), 405);
  await expectStatus(request('/unknown'), 404);
  pass('health, response headers, wrong method and unknown path');

  for (const credentials of [{}, { key: 'wrong' }, { key: 'x'.repeat(201) }]) {
    const { data } = await expectStatus(api('whoami', credentials), 401);
    assert.deepEqual(data, { ok: false, error: 'unauthorized' });
  }
  const ip = '192.0.2.15';
  for (let attempt = 1; attempt <= 11; attempt++) {
    await expectStatus(api('whoami', { ip, key: 'wrong' }), attempt === 11 ? 429 : 401);
  }
  const beforeBlocked = await readAudit(dataDir);
  const ipEntries = beforeBlocked.trim().split('\n').map(JSON.parse).filter((entry) => entry.ip === ip);
  assert.equal(ipEntries.length, 11);
  assert.equal(ipEntries.at(-1).status, 429);
  for (const key of ['wrong', null, 'wrong', 'wrong']) {
    const blocked = await expectStatus(api('whoami', { ip, key }), 429);
    assert.ok(Number(blocked.headers.get('Retry-After')) > 0);
  }
  assert.equal(await readAudit(dataDir), beforeBlocked, 'already-blocked requests must not grow the audit');
  const duringBlock = await expectStatus(api('whoami', { ip, lane: 'mo' }), 200);
  assert.equal(duringBlock.data.lane, 'mo');
  pass('valid key works during IP block, trigger is audited and blocked failures are quiet');

  for (const { lane, name } of participants) {
    const { data } = await expectStatus(api('whoami', { lane }), 200);
    assert.deepEqual(data, { ok: true, lane, name, lanes: lane === 'outside' ? ['outside', 'mo'] : lanes });
  }
  pass('whoami shows outside only itself and mo, unrestricted identities see all lanes');
  const visible = (await expectStatus(api('lanes', { lane: 'outside' }), 200)).data.lanes;
  assert.deepEqual(visible.map((item) => item.lane), ['outside', 'mo']);
  for (const item of visible) {
    assert.deepEqual(Object.keys(item).sort(), ['lane', 'last_seen', 'name', 'online', 'pending']);
  }
  pass('restricted lanes list retains presence fields only for visible peers and self');

  const refusals = [
    [{ to: 'main-a' }, 'recipient'],
    [{ to: 'all' }, 'recipient'],
    [{ to: 'unknown' }, 'recipient'],
    [{ topic: 'deployment' }, 'topic'],
    [{ authorized: true }, 'authorized'],
  ];
  for (const [fields, reason] of refusals) {
    const { data } = await expectStatus(send('outside', { to: 'mo', ...fields }), 403);
    assert.equal(data.error, `${reason} not allowed for this lane`);
  }
  for (const lane of lanes) assert.deepEqual(await poll(lane), []);
  pass('restricted sends reject hidden and unknown lanes, broadcast, deployment and authorization without delivery');

  const { data: { ids: [id] } } = await expectStatus(send('mo'), 200);
  assert.match(id, /^\d{15}-[a-f0-9]{8}$/);
  const [message] = await poll('main-a');
  assert.equal(message.id, id);
  assert.deepEqual(message, {
    id, ts: message.ts, from: 'mo', to: 'main-a', type: 'task', topic: 'work', subject: markerSubject,
    authorized: false, refs: { branch: null, pr: null, paths: [] }, reply_to: null, body: markerBody,
  });
  for (const lane of ['mo', 'main-a']) {
    const { data } = await expectStatus(api(`read?id=${id}`, { lane }), 200);
    assert.deepEqual(data.message, message);
  }
  await expectStatus(api(`read?id=${id}`, { lane: 'kalidot' }), 404);
  await expectStatus(api(`read?id=${id}`, { lane: 'outside' }), 404);
  await expectStatus(api('done', { lane: 'mo', body: { id } }), 404);
  await expectStatus(api('ack', { lane: 'main-a', body: { id } }), 200);
  await expectStatus(api('ack', { lane: 'main-a', body: { id } }), 404);
  const acks = await poll('mo');
  assert.equal(acks.length, 1);
  assert.equal(acks[0].type, 'ack');
  assert.equal(acks[0].topic, 'work');
  assert.equal(acks[0].reply_to, id);
  assert.equal(acks[0].body, 'Received and processing (task) from mo.');
  assert.deepEqual(await poll('main-a'), []);
  for (const lane of ['mo', 'main-a']) await expectStatus(api(`read?id=${id}`, { lane }), 404);
  await expectStatus(api('done', { lane: 'main-a', body: { id } }), 404);
  pass('send, poll, read privacy and acknowledgement removes the original');

  const spoof = await expectStatus(send('mo', { from: 'kalidot' }), 403);
  assert.equal(spoof.data.error, "from does not match your key's lane");
  assert.deepEqual(await poll('main-a'), []);
  pass('sender spoof refused without enqueueing');

  for (const fields of [{ topic: 'unknown' }, { topic: undefined }, { type: 'fyi', authorized: true },
    { to: 'unknown' }, { refs: { extra: 'value' } }, { refs: { paths: [2] } }, { reply_to: 'invalid' }]) {
    await expectStatus(send('mo', fields), 400);
  }
  pass('topic, recipient, FYI authorization and ref validation');

  for (const [rule, fields] of [
    ['fleet-key', { body: keys.mo }], ['assignment', { subject: 'password: hunter22x' }],
    ['private-key', { refs: { paths: ['-----BEGIN RSA PRIVATE KEY-----'] } }],
    ['jwt', { body: 'eyJabcdefghijk.abcdefghijk.abcdefghijk' }],
  ]) {
    const { data } = await expectStatus(send('mo', fields), 422);
    assert.ok(data.error.includes(`(${rule})`));
  }
  const { data: { ids: [plain] } } = await expectStatus(send('mo', { body: 'please reset the password page' }), 200);
  await expectStatus(api('ack', { lane: 'main-a', body: { id: plain, body: keys['main-a'] } }), 422);
  assert.equal((await poll('main-a'))[0].id, plain);
  await done('main-a', plain);
  await expectStatus(api('done', { lane: 'main-a', body: { id: plain } }), 404);
  pass('secret guard covers subject, body, refs and ack, accepts plain text');

  await expectStatus(api('send', { lane: 'mo', raw: 'x'.repeat(17_000) }), 413);
  const chunked = new ReadableStream({ start(controller) {
    controller.enqueue(new Uint8Array(10_000));
    controller.enqueue(new Uint8Array(7000));
    controller.close();
  } });
  const big = await fetch(`${base}/v1/send`, {
    method: 'POST', duplex: 'half', body: chunked,
    headers: { Authorization: `Bearer ${keys.mo}`, 'Content-Type': 'application/json' },
  });
  assert.equal(big.status, 413);
  assert.deepEqual(await big.json(), { ok: false, error: 'body too large' });
  await expectStatus(send('mo', { body: 'x'.repeat(8001) }), 400);
  await expectStatus(api('send', { lane: 'mo', raw: '{}', contentType: 'text/plain' }), 415);
  await expectStatus(api('send', { lane: 'mo', raw: '{' }), 400);
  await expectStatus(api('send', { lane: 'mo', body: [] }), 400);
  pass('content type, invalid JSON and body limits including chunked uploads');

  for (let attempt = 0; attempt < 3; attempt++) {
    const { data: { ids: [closedId] } } = await expectStatus(send('mo', { to: 'mo' }), 200);
    await done('mo', closedId);
  }
  const limited = await expectStatus(send('mo'), 429);
  assert.match(limited.headers.get('Retry-After'), /^\d+$/);
  assert.equal(limited.data.retry_after_s, Number(limited.headers.get('Retry-After')));
  await expectStatus(api('ack', { lane: 'mo', body: { id: acks[0].id } }), 429);
  pass('sixth write returns 429 with Retry-After, ack shares the send limit');

  const started = performance.now();
  const waiting = api('wait?timeout=5', { lane: 'kalidot' });
  await sleep(100);
  await expectStatus(api('wait?timeout=1', { lane: 'kalidot' }), 409);
  const { data: { ids: [wakeId] } } = await expectStatus(send('main-a', { to: 'kalidot' }), 200);
  const { data: wake } = await expectStatus(waiting, 200);
  assert.equal(wake.messages[0].id, wakeId);
  assert.ok(performance.now() - started < 3000);
  await done('kalidot', wakeId);
  const quietStart = performance.now();
  const silent = api('wait?timeout=2', { lane: 'kalidot' });
  await sleep(100);
  const { data: { ids: [fyi] } } = await expectStatus(send('main-a', { to: 'kalidot', type: 'fyi' }), 200);
  assert.deepEqual((await expectStatus(silent, 200)).data.messages, []);
  assert.ok(performance.now() - quietStart >= 1800);
  assert.equal((await poll('kalidot'))[0].id, fyi);
  const { data: presence } = await expectStatus(api('lanes', { lane: 'main-a' }), 200);
  assert.equal(presence.lanes.find((entry) => entry.lane === 'kalidot').pending, 0);
  const abort = new AbortController();
  const cleanupDeadline = performance.now() + 3500;
  const abandoned = api('wait?timeout=5', { lane: 'kalidot', signal: abort.signal });
  const aborted = assert.rejects(abandoned, { name: 'AbortError' });
  await sleep(100);
  await expectStatus(api('wait?timeout=1', { lane: 'kalidot' }), 409);
  abort.abort();
  await aborted;
  for (;;) {
    const remaining = Math.ceil(cleanupDeadline - performance.now());
    assert.ok(remaining > 0, 'replacement wait must open before the abandoned wait expires');
    const replacement = await api('wait?timeout=1', { lane: 'kalidot', signal: AbortSignal.timeout(remaining) });
    if (replacement.status === 200) break;
    assert.equal(replacement.status, 409);
    await sleep(50);
  }
  pass('wait wake latency, duplicate exclusion, silent FYI and disconnect cleanup');

  const cliSend = await cli('kalidot', 'send', '--to', 'main-a', '--topic', 'fixes', '--subject', 'CLI smoke', '--body', 'hello');
  const cliId = cliSend.stdout.match(/sent task -> main-a id=(\d{15}-[a-f0-9]{8})/)?.[1];
  assert.ok(cliId);
  assert.equal(JSON.parse((await cli('main-a', 'poll', '--json')).stdout)[0].id, cliId);
  const cliPoll = (await cli('main-a', 'poll')).stdout;
  assert.match(cliPoll, /\[task\] CLI smoke/);
  assert.match(cliPoll, /topic=fixes  orient\/read-only/);
  assert.ok(cliPoll.includes(`fleet-remote.mjs ack --id ${cliId}`));
  const cliWait = await cli('main-a', 'wait', '--timeout', '0');
  assert.match(cliWait.stdout, /^FLEET-REMOTE: listening on main-a via /);
  assert.match(cliWait.stdout, /FLEET-REMOTE WAKE — lane main-a/);
  assert.ok(cliWait.stdout.includes(cliId));
  assert.match((await cli('kalidot', 'wait', '--timeout', '0.5')).stdout, /quiet on kalidot/);
  for (const value of ['', '   ']) {
    await assert.rejects(cli('main-a', 'wait', '--timeout', value), {
      code: 2, stderr: /^fleet-remote: --timeout must be a non-negative number\s*$/,
    });
  }
  await assert.rejects(cli(undefined, 'wait'), { code: 1, stderr: /fleet-remote: 401 unauthorized/ });
  await assert.rejects(cli('mo', 'read', '--id', cliId), { code: 2, stderr: /fleet-remote: 404 not found/ });
  pass('client send, human and JSON poll, WAKE, timeout validation and HTTP exit codes');

  const sharedFile = join(temp, 'shared profiles.json');
  const shared = { note: 'synthetic test keys', url: base, keys: { mo: keys.mo, 'main-a': keys['main-a'] } };
  await writeFile(sharedFile, JSON.stringify(shared), { mode: 0o600 });
  const fileConfig = { FLEET_REMOTE_URL: '', FLEET_REMOTE_KEY: '', FLEET_REMOTE_PROFILE: undefined };
  for (const lane of ['mo', 'main-a']) {
    const { stdout } = await runCli(fileConfig, 'whoami', '--config', sharedFile, '--profile', lane);
    assert.equal(stdout.trim(), lane);
  }
  assert.equal((await runCli({ ...fileConfig, FLEET_REMOTE_PROFILE: 'mo' }, 'whoami', '--config', sharedFile)).stdout.trim(), 'mo');
  const followUp = `--config '${sharedFile}' --profile main-a`;
  const sharedWait = await runCli(fileConfig, 'wait', '--config', sharedFile, '--profile', 'main-a');
  assert.ok(sharedWait.stdout.includes(`fleet-remote.mjs read --id ${cliId} ${followUp}`));
  assert.ok(sharedWait.stdout.includes('Handle each per protocol: read -> ack (fyi: done) -> act only if authorized & in-mandate -> ' +
    `send a report (--reply-to <id>) when finished, then RE-ARM: node fleet-remote.mjs wait ${followUp}`));
  await assert.rejects(runCli(fileConfig, 'whoami', '--config', sharedFile, '--profile', 'missing'), (error) => {
    assert.equal(error.code, 2);
    assert.match(error.stderr, /fleet-remote: no key for profile "missing" in config file/);
    assert.doesNotMatch(error.stdout + error.stderr, /fbk_/);
    return true;
  });
  await writeFile(sharedFile, JSON.stringify({ ...shared, key: keys.mo }));
  assert.equal((await runCli(fileConfig, 'whoami', '--config', sharedFile, '--profile', 'main-a')).stdout.trim(), 'mo');
  pass('shared keys file, config and profile follow-ups, missing profile redaction and single-key precedence');

  const unusedPort = await freePort();
  await assert.rejects(runCli({ FLEET_REMOTE_URL: `http://127.0.0.1:${unusedPort}/fleet-bus`, FLEET_REMOTE_KEY: keys.mo }, 'whoami'), {
    code: 2, stderr: /fleet-remote: request failed \(ECONNREFUSED\)/,
  });
  pass('client network errors include a cause code');

  const fixture = (at, n, type = 'task') => ({ op: 'msg', msg: {
    ...message, type, ts: new Date(at).toISOString(),
    id: `${String(at).padStart(15, '0')}-${n.toString(16).padStart(8, '0')}`,
  } });
  await stop();
  const replayTime = Date.now();
  const day = new Date(replayTime).toISOString().slice(0, 10);
  const dayFile = join(dataDir, `bus-${day}.jsonl`);
  const validBatch = [fixture(replayTime, 0), fixture(replayTime, 1)];
  const invalidMessage = fixture(replayTime, 2);
  const duplicateMessage = fixture(replayTime, 3);
  const nestedMessage = fixture(replayTime, 4);
  const batches = [validBatch, [invalidMessage, { op: 'done', id: 'invalid' }],
    [duplicateMessage, duplicateMessage], [nestedMessage, { op: 'batch', events: validBatch }]];
  await appendFile(dayFile, batches.map((events) => JSON.stringify({ op: 'batch', events }) + '\n').join('') + '{"op":');
  // The original receipt, FYI, CLI task and two valid fixture messages are still pending.
  assert.equal(await start(env), 5);
  const replayed = (await poll('main-a')).map((entry) => entry.id);
  assert.deepEqual(new Set(replayed), new Set([cliId, ...validBatch.map(({ msg }) => msg.id)]));
  await expectStatus(api(`read?id=${id}`, { lane: 'mo' }), 404);
  for (const { msg } of [invalidMessage, duplicateMessage, nestedMessage]) {
    await expectStatus(api(`read?id=${msg.id}`, { lane: 'main-a' }), 404);
  }
  pass('restart holds only pending records, accepts valid batches and discards invalid batches whole');
  const { data: { ids: broadcast } } = await expectStatus(send('mo', { to: 'all', type: 'fyi' }), 200);
  assert.equal(broadcast.length, 2);
  assert.ok((await poll('main-a')).some((entry) => entry.id === broadcast[0]));
  assert.ok((await poll('kalidot')).some((entry) => entry.id === broadcast[1]));
  assert.ok(!(await poll('mo')).some((entry) => broadcast.includes(entry.id)));
  assert.deepEqual(await poll('outside'), []);
  pass('mo broadcast reaches main-a and kalidot but skips its seeOnly partner outside');

  const unreachable = 'recipient not reachable from this lane';
  const blockedSend = await expectStatus(send('main-a', { to: 'outside' }), 403);
  assert.equal(blockedSend.data.error, unreachable);
  assert.deepEqual(await poll('outside'), []);
  pass('direct send from main-a to outside is refused without delivery');

  const { data: { ids: [workId] } } = await expectStatus(send('outside', { to: 'mo' }), 200);
  const work = (await poll('mo')).find((entry) => entry.id === workId);
  assert.equal(work.from, 'outside');
  assert.equal(work.topic, 'work');
  assert.deepEqual((await expectStatus(api(`read?id=${workId}`, { lane: 'outside' }), 200)).data.message, work);
  await expectStatus(api('ack', { lane: 'mo', body: { id: workId } }), 200);
  const { data: { ids: [replyId] } } = await expectStatus(send('mo', { to: 'outside', topic: 'fixes', reply_to: workId }), 200);
  const replies = await poll('outside');
  assert.deepEqual(replies.map(({ type, from, reply_to }) => [type, from, reply_to]),
    [['ack', 'mo', workId], ['task', 'mo', workId]]);
  await done('outside', replies[0].id);
  assert.deepEqual((await expectStatus(api(`read?id=${replyId}`, { lane: 'outside' }), 200)).data.message, replies[1]);
  await expectStatus(api('ack', { lane: 'outside', body: { id: replyId } }), 200);
  const receipt = (await poll('mo')).find((entry) => entry.reply_to === replyId);
  assert.equal(receipt.type, 'ack');
  assert.equal(receipt.from, 'outside');
  await done('mo', receipt.id);
  pass('outside work reaches mo, send and ack replies work both ways, and read stays private');

  const { data: { ids: [deployment] } } = await expectStatus(send('mo', { to: 'outside', topic: 'deployment' }), 200);
  const blockedTopic = await expectStatus(api('ack', { lane: 'outside', body: { id: deployment, body: markerBody } }), 403);
  assert.equal(blockedTopic.data.error, 'topic not allowed for this lane');
  assert.ok(!(await poll('mo')).some((entry) => entry.reply_to === deployment));
  await done('outside', deployment);
  pass('ack enforces topic restrictions and leaves refused messages available for done');

  await stop();
  const unlocked = participants.map(({ lane, name, sha256 }) => ({ lane, name, sha256 }));
  const isolated = unlocked.map((entry) => entry.lane === 'outside' ? { ...entry, seeOnly: true } : entry);
  await writeFile(keysFile, JSON.stringify({ participants: isolated }));
  await start(env);
  assert.equal((await expectStatus(send('mo', { to: 'outside' }), 403)).data.error, unreachable);
  assert.equal((await expectStatus(send('outside', { to: 'mo' }), 403)).data.error, 'recipient not allowed for this lane');
  assert.deepEqual(await poll('outside'), []);
  pass('seeOnly without sendTo has no partners in either direction');

  await stop();
  await writeFile(keysFile, JSON.stringify({ participants: unlocked }));
  await start(env);
  const { data: { ids: everyone } } = await expectStatus(send('main-a', { to: 'all' }), 200);
  assert.equal(everyone.length, lanes.length - 1);
  for (const lane of lanes) {
    const delivered = (await poll(lane)).filter((entry) => everyone.includes(entry.id));
    assert.equal(delivered.length, lane === 'main-a' ? 0 : 1);
    if (delivered.length) await done(lane, delivered[0].id);
  }
  pass('without lock fields a broadcast reaches every other lane exactly once');

  // Queue both directions before locking: neither new direct send would be admitted after restart.
  const { data: { ids: [toOutside] } } = await expectStatus(send('main-a', { to: 'outside' }), 200);
  const { data: { ids: [fromOutside] } } = await expectStatus(send('outside'), 200);
  await stop();
  await writeFile(keysFile, JSON.stringify({ participants }));
  await start(env);
  for (const [lane, sender, incoming, error] of [
    ['outside', 'main-a', toOutside, 'recipient not allowed for this lane'],
    ['main-a', 'outside', fromOutside, unreachable],
  ]) {
    const { data } = await expectStatus(api('ack', { lane, body: { id: incoming, body: markerBody } }), 403);
    assert.equal(data.error, error);
    assert.ok(!(await poll(sender)).some((entry) => entry.reply_to === incoming));
    await done(lane, incoming);
  }
  pass('ack checks both outbound and inbound recipient locks before closing queued work');

  await stop();
  const old = { ...message, id: '000946684800000-01020304', ts: '2000-01-01T00:00:00.000Z' };
  await writeFile(join(dataDir, 'bus-2000-01-01.jsonl'), JSON.stringify({ op: 'msg', msg: old }) + '\n');
  await writeFile(join(dataDir, 'audit-2000-01-01.jsonl'), '{}\n');
  await start(env);
  assert.ok(!(await readdir(dataDir)).some((file) => file.includes('2000-01-01')));
  await expectStatus(api(`read?id=${old.id}`, { lane: 'main-a' }), 404);
  assert.ok((await poll('main-a')).some((entry) => entry.id === broadcast[0]));
  pass('restart recovers torn tail, replays broadcasts and removes data past retention');

  const audits = await readAudit(dataDir);
  assert.ok(audits.length > 0);
  const entries = audits.trim().split('\n').map(JSON.parse);
  const denied = entries.filter((entry) => entry.lane === 'outside' && entry.action === 'send' && entry.status === 403);
  assert.deepEqual(denied.map((entry) => entry.reason),
    [...refusals.map(([, reason]) => `${reason}-not-allowed`), 'recipient-not-allowed']);
  const inbound = entries.filter((entry) => entry.lane === 'main-a' && entry.reason === 'recipient-not-reachable');
  assert.deepEqual(inbound.map(({ action, status }) => [action, status]), [['send', 403], ['ack', 403]]);
  pass('refused sends record status and reason codes');
  assert.ok(entries.some((entry) => entry.action === 'spoof' && entry.status === 403));
  assert.ok(entries.some((entry) => entry.action === 'secret-refused' && entry.rule === 'fleet-key'));
  assert.equal(entries.filter((entry) => entry.action === 'wait' && entry.status === 200).length, 3);
  assert.ok(!entries.some((entry) => entry.action === 'health'));
  for (const privateValue of [markerSubject, markerBody, 'CLI smoke', 'hunter22x', 'fbk_',
    ...Object.values(keys), ...participants.map((entry) => entry.sha256)]) {
    assert.ok(!audits.includes(privateValue), 'audit must not contain message text or key material');
  }
  pass('audit records spoof and secret rules without contents, skips health and empty waits');

  assert.doesNotMatch(await readFile(server, 'utf8'), /child_process|node:vm|worker_threads|\beval\s*\(|\bnew\s+Function\b/);
  pass('server source has no execution primitives');

  const current = await poll('main-a');
  const peerCount = (await poll('kalidot')).length;
  const senderCount = (await poll('mo')).length;
  await stop();
  const time = Date.now();
  const full = Array.from({ length: 500 - current.length }, (_, index) => fixture(time, index));
  await appendFile(join(dataDir, `bus-${new Date(time).toISOString().slice(0, 10)}.jsonl`),
    full.map((record) => JSON.stringify(record) + '\n').join(''));
  const expiredAt = time - 26 * 60 * 60 * 1000;
  const expired = ['fyi', 'note', 'report', 'ack'].map((type, index) => fixture(expiredAt, index, type));
  await appendFile(join(dataDir, `bus-${new Date(expiredAt).toISOString().slice(0, 10)}.jsonl`),
    expired.map((record) => JSON.stringify(record) + '\n').join(''));
  assert.equal(await start({ ...env, FLEET_BUS_REQ_PER_MIN: '3' }), 500 + peerCount + senderCount);
  const inbox = await poll('main-a');
  assert.equal(inbox.length, 500);
  assert.ok(inbox.every((entry) => !expired.some(({ msg }) => msg.id === entry.id)));
  await expectStatus(api(`read?id=${expired[0].msg.id}`, { lane: 'main-a' }), 404);
  await expectStatus(send('mo', { to: 'all' }), 507);
  assert.equal((await poll('kalidot')).length, peerCount);
  await expectStatus(api('whoami', { lane: 'mo' }), 200);
  await poll('mo');
  const requestLimited = await expectStatus(api('whoami', { lane: 'mo' }), 429);
  assert.ok(Number(requestLimited.headers.get('Retry-After')) > 0);
  pass('expiry, 500-message inbox cap, atomic broadcast admission and request rate limit');

  const fires = [];
  const routine = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      fires.push({ path: req.url, auth: req.headers.authorization, version: req.headers['anthropic-version'], body: JSON.parse(raw) });
      res.writeHead(200, { 'Content-Type': 'application/json' }).end('{"type":"routine_fire"}');
    });
  });
  await new Promise((resolve) => routine.listen(0, '127.0.0.1', resolve));
  routine.unref();
  const fireUrl = (trigger) => `http://127.0.0.1:${routine.address().port}/v1/claude_code/routines/${trigger}/fire`;
  const logged = (line) => stdout.split(`fleet-bus wake: ${line}\n`).length - 1;
  const creds = join(temp, 'creds');
  await mkdir(creds);
  await writeFile(join(creds, 'keys.json'), await readFile(keysFile));
  const wakeToken = `sk-ant-oat01-${randomBytes(24).toString('base64url')}`;
  const wakeEnv = {
    ...env, CREDENTIALS_DIRECTORY: creds, FLEET_BUS_WAKE_LANE: 'kalidot',
    FLEET_BUS_WAKE_URL: fireUrl('trig_test'),
  };
  const burst = async () => {
    const ids = [];
    for (const fields of [{}, { type: 'fyi' }, { type: 'ack' }, {}]) {
      ids.push((await expectStatus(send('mo', { to: 'kalidot', ...fields }), 200)).data.ids[0]);
    }
    await expectStatus(send('mo', { to: 'outside' }), 200);
    await sleep(6500);
    return ids;
  };
  await stop();
  await start(wakeEnv);
  assert.equal(logged('kalidot trigger not configured'), 1);
  await burst();
  assert.equal(fires.length, 0);
  assert.equal(logged('kalidot trigger not configured'), 2);
  await stop();
  await writeFile(join(creds, 'fleet-bus.wake-token'), wakeToken + '\n', { mode: 0o600 });
  await start(wakeEnv);
  assert.equal(logged('kalidot trigger configured'), 1);
  const ids = await burst();
  const legacyFire = { path: '/v1/claude_code/routines/trig_test/fire', auth: `Bearer ${wakeToken}`, version: '2023-06-01', body: { text: ids[3] } };
  assert.deepEqual(fires, [legacyFire]);
  assert.equal(logged('kalidot status 200'), 1);
  assert.ok(!stdout.includes(wakeToken) && !stdout.includes(markerSubject) && !stdout.includes('trig_test'));
  pass('wake hook: fails closed without a token, one call per burst for its lane, message id only, status-only log');

  // Several lanes: each has its own Fire URL and token and batches and spaces its calls on its own.
  // The unscoped URL and token stay with FLEET_BUS_WAKE_LANE and never reach another lane. main-a's
  // inbox is full from the cap check above, so it only shows the startup line.
  const laneToken = `sk-ant-oat01-${randomBytes(24).toString('base64url')}`;
  const otherToken = `sk-ant-oat01-${randomBytes(24).toString('base64url')}`;
  await writeFile(join(creds, 'fleet-bus.wake-token.mo'), laneToken + '\n', { mode: 0o600 });
  await writeFile(join(creds, 'fleet-bus.wake-token.main-a'), otherToken + '\n', { mode: 0o600 });
  await stop();
  await start({
    ...wakeEnv, FLEET_BUS_WAKE_LANES: ' kalidot,mo, main-a,outside,Bad/Lane,',
    FLEET_BUS_WAKE_URL_MO: fireUrl('trig_lane'), FLEET_BUS_WAKE_URL_OUTSIDE: fireUrl('trig_outside'),
  });
  assert.equal(logged('kalidot trigger configured'), 1);
  assert.equal(logged('mo trigger configured'), 1);
  assert.equal(logged('main-a trigger not configured'), 1, 'a token without a URL, and the unscoped URL is not its own');
  assert.equal(logged('outside trigger not configured'), 1, 'a URL without a token, and the unscoped token is not its own');
  assert.equal(logged('ignoring an invalid lane name'), 1);
  const kalidotFirst = (await expectStatus(send('mo', { to: 'kalidot' }), 200)).data.ids[0];
  await expectStatus(send('mo', { to: 'outside' }), 200);
  await sleep(6500);
  const kalidotFire = { ...legacyFire, body: { text: kalidotFirst } };
  assert.deepEqual(fires.slice(1), [kalidotFire]);
  assert.equal(logged('outside trigger not configured'), 2);
  const laneFirst = (await expectStatus(send('main-a', { to: 'mo' }), 200)).data.ids[0];
  await expectStatus(send('mo', { to: 'kalidot' }), 200);
  await sleep(6500);
  assert.deepEqual(fires.slice(1), [kalidotFire, {
    path: '/v1/claude_code/routines/trig_lane/fire', auth: `Bearer ${laneToken}`, version: '2023-06-01', body: { text: laneFirst },
  }], 'mo fires while kalidot waits out its own 2-minute gap');
  assert.equal(logged('kalidot status 200'), 1);
  assert.equal(logged('mo status 200'), 1);
  for (const secret of [wakeToken, laneToken, otherToken, 'trig_', markerSubject]) assert.ok(!stdout.includes(secret));
  await stop();
  await start({ ...wakeEnv, FLEET_BUS_WAKE_LANE: '', FLEET_BUS_WAKE_LANES: 'kalidot' });
  assert.equal(logged('kalidot trigger not configured'), 1, 'the unscoped URL and token need FLEET_BUS_WAKE_LANE');
  pass('wake hook: several lanes each with their own URL, token and timers, fail closed per lane, no cross-lane leakage');
  console.log(`selfcheck: all ${checks} checks passed`);
} finally {
  await stop();
  assert.equal(dirname(temp), testDir);
  await rm(temp, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
}
