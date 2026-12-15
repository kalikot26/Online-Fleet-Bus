import http from 'node:http';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import {
  closeSync, createReadStream, existsSync, fsyncSync, mkdirSync, openSync, readdirSync, readFileSync, unlinkSync, writeSync,
} from 'node:fs';
import { isIP } from 'node:net';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

const HOST = '127.0.0.1';
const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;
const MAX_BODY = 16_384;
const MAX_PENDING = 500;
const LANE = /^[a-z0-9][a-z0-9-]{0,39}$/;
const ID = /^\d{15}-[a-f0-9]{8}$/;
const FILE = /^(bus|audit)-(\d{4}-\d{2}-\d{2})\.jsonl$/;
const TYPES = new Set(['task', 'correction', 'report', 'ack', 'gate', 'blocked', 'note', 'fyi']);
const TOPICS = new Set(['deployment', 'staging-deploy', 'migrations', 'fixes', 'work']);
const EXPIRY = { fyi: 2 * 60 * MINUTE, note: DAY, report: DAY, ack: DAY };
const METHODS = new Map(Object.entries({
  whoami: 'GET', send: 'POST', poll: 'GET', read: 'GET', done: 'POST', ack: 'POST', wait: 'GET', lanes: 'GET',
}));
const HEADERS = {
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
};
const SECRET_RULES = [
  ['private-key', /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ['fleet-key', /fbk_[A-Za-z0-9_-]{20,}/],
  ['openai-anthropic', /\bsk-(ant-)?[A-Za-z0-9_-]{20,}/],
  ['github', /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}/],
  ['slack', /\bxox[abprs]-[A-Za-z0-9-]{10,}/],
  ['aws', /\bAKIA[0-9A-Z]{16}\b/],
  ['google', /\bAIza[0-9A-Za-z_-]{35}\b/],
  ['jwt', /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/],
  ['bearer', /\bBearer\s+[A-Za-z0-9._~+/=-]{20,}/],
  ['credential-url', /(?<![a-z0-9+.-])[0-9+.-]*[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]+@/],
  ['assignment', /\b(password|passwd|pwd|passphrase|secret|api[_-]?key|access[_-]?key|token|client[_-]?secret)\b\s*[:=]\s*["']?[^\s"']{6,}/i],
];

const sha256 = (key) => createHash('sha256').update(key).digest();
const iso = (time = Date.now()) => new Date(time).toISOString();
const object = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const string = (value, max, min = 0) => typeof value === 'string' && value.length >= min && value.length <= max;
const matches = (pattern, value) => typeof value === 'string' && pattern.test(value);
const validTime = (value) => typeof value === 'string' && Number.isFinite(Date.parse(value));
const expired = (msg, now = Date.now()) => now >= Date.parse(msg.ts) + (EXPIRY[msg.type] ?? Infinity);

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function setting(name, fallback, max = Number.MAX_SAFE_INTEGER) {
  const value = Number(process.env[name] ?? fallback);
  if (!Number.isSafeInteger(value) || value < 1 || value > max) throw new Error(`invalid ${name}`);
  return value;
}

function loadParticipants(file) {
  if (!file) throw new Error('set CREDENTIALS_DIRECTORY or FLEET_BUS_KEYS_FILE');
  let config;
  try {
    config = JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    throw new Error('cannot read or parse the keys file');
  }
  if (!Array.isArray(config?.participants) || !config.participants.length) {
    throw new Error('keys file must contain at least one participant');
  }
  const participants = new Map();
  const hashes = new Set();
  for (const entry of config.participants) {
    if (!object(entry) || !matches(LANE, entry.lane) || typeof entry.name !== 'string' ||
        !matches(/^[a-f0-9]{64}$/, entry.sha256) || participants.has(entry.lane) || hashes.has(entry.sha256)) {
      throw new Error('invalid or duplicate participant in keys file');
    }
    const { seeOnly = false, sendTo = seeOnly ? [] : undefined, topics, canAuthorize = true } = entry;
    if ((sendTo !== undefined && (!Array.isArray(sendTo) || !sendTo.every((lane) => matches(LANE, lane)))) ||
        (topics !== undefined && (!Array.isArray(topics) || !topics.every((topic) => TOPICS.has(topic)))) ||
        typeof canAuthorize !== 'boolean' || typeof seeOnly !== 'boolean' ||
        (seeOnly && (entry.lane === 'all' || sendTo.includes('all')))) {
      throw new Error('invalid participant policy in keys file');
    }
    hashes.add(entry.sha256);
    participants.set(entry.lane, {
      lane: entry.lane, name: entry.name, hash: Buffer.from(entry.sha256, 'hex'),
      sendTo: sendTo && new Set(sendTo), topics: topics && new Set(topics), canAuthorize, seeOnly,
      lastSeen: null, requests: [], sends: [],
    });
  }
  for (const { lane, sendTo } of participants.values()) {
    for (const recipient of sendTo ?? []) {
      if (recipient === lane || !participants.has(recipient)) throw new Error('invalid participant recipient in keys file');
    }
  }
  return participants;
}

function guardOutbound(participant, { to, topic, authorized }, audit) {
  const deny = (field) => {
    audit.reason = `${field}-not-allowed`;
    throw new HttpError(403, `${field} not allowed for this lane`);
  };
  if (participant.sendTo && (to === 'all' || !participant.sendTo.has(to))) deny('recipient');
  if (participant.topics && !participant.topics.has(topic)) deny('topic');
  if (!participant.canAuthorize && authorized === true) deny('authorized');
}

function guardInbound(recipient, from, audit) {
  if (recipient?.seeOnly && !recipient.sendTo.has(from)) {
    audit.reason = 'recipient-not-reachable';
    throw new HttpError(403, 'recipient not reachable from this lane');
  }
}

function prune(window, now) {
  while (window.length && window[0] <= now - MINUTE) window.shift();
}

function seconds(ms) {
  return Math.max(1, Math.ceil(ms / 1000));
}

function clientIp(req) {
  const peer = req.socket.remoteAddress;
  const realIp = req.headers['x-real-ip'];
  return (peer === HOST || peer === '::1') && typeof realIp === 'string' && !realIp.includes('%') && isIP(realIp) ? realIp : peer;
}

function refsValid(refs) {
  return object(refs) && Object.entries(refs).every(([key, value]) => {
    if (key === 'branch' || key === 'pr') return string(value, 300);
    return key === 'paths' && Array.isArray(value) && value.length <= 20 && value.every((item) => string(item, 300));
  });
}

function textValid({ type, topic, subject, body, authorized }) {
  return TYPES.has(type) && TOPICS.has(topic) && string(subject, 200, 1) && string(body, 8000) &&
    typeof authorized === 'boolean' && !(type === 'fyi' && authorized);
}

function guardSecrets({ subject, body, refs }, audit) {
  const fields = [subject, body, refs.branch ?? '', refs.pr ?? '', ...(refs.paths ?? [])];
  for (const [rule, pattern] of SECRET_RULES) {
    if (!fields.some((value) => pattern.test(value))) continue;
    Object.assign(audit, { action: 'secret-refused', rule });
    throw new HttpError(422, `refused: looks like a secret (${rule}). Never put keys, passwords or tokens on the bus.`);
  }
}

async function jsonBody(req, audit) {
  if (!/^application\/json\s*(?:;|$)/i.test(req.headers['content-type'] ?? '')) {
    throw new HttpError(415, 'Content-Type must be application/json');
  }
  if (Number(req.headers['content-length']) > MAX_BODY) throw new HttpError(413, 'body too large');
  const chunks = [];
  audit.bytes = 0;
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    audit.bytes += chunk.length;
    if (audit.bytes > MAX_BODY) throw new HttpError(413, 'body too large');
    chunks.push(chunk);
  }
  let value;
  try {
    value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)));
  } catch {
    throw new HttpError(400, 'invalid JSON');
  }
  if (!object(value)) throw new HttpError(400, 'body must be a JSON object');
  return value;
}

// Fires a lane's claude.ai routine (its API trigger) when work lands for that lane. The lanes are
// FLEET_BUS_WAKE_LANES (comma-separated) plus the older single FLEET_BUS_WAKE_LANE. Each lane has its
// own Fire URL, FLEET_BUS_WAKE_URL_<LANE> (upper case, - as _), and its own token, the systemd
// credential fleet-bus.wake-token.<lane>. The unscoped FLEET_BUS_WAKE_URL and fleet-bus.wake-token
// belong only to FLEET_BUS_WAKE_LANE. A lane missing either calls nothing. Each lane batches and
// spaces its calls on its own. The call carries only the message id, and the log only the lane and
// the HTTP status.
const WAKE_DELAY = 5000; // messages this close together make one call
const WAKE_GAP = 2 * MINUTE; // a routine accepts at most 30 fires per hour

function wakeHook(credentials) {
  const legacy = process.env.FLEET_BUS_WAKE_LANE?.trim();
  const lanes = new Set([legacy, ...(process.env.FLEET_BUS_WAKE_LANES ?? '').split(',').map((lane) => lane.trim())]);
  const token = (name) => {
    try {
      return credentials ? readFileSync(join(credentials, name), 'utf8').trim() : undefined;
    } catch { /* fails closed */ }
  };
  const wakers = new Map();
  for (const lane of lanes) {
    if (!lane) continue;
    if (!matches(LANE, lane)) {
      console.log('fleet-bus wake: ignoring an invalid lane name');
      continue;
    }
    const url = process.env[`FLEET_BUS_WAKE_URL_${lane.toUpperCase().replaceAll('-', '_')}`] ??
      (lane === legacy ? process.env.FLEET_BUS_WAKE_URL : undefined);
    wakers.set(lane, laneWake(lane, url, token(`fleet-bus.wake-token.${lane}`) ??
      (lane === legacy ? token('fleet-bus.wake-token') : undefined)));
  }
  return (msg) => wakers.get(msg.to)?.(msg);
}

function laneWake(lane, url, token) {
  const configured = matches(/^https?:\/\/\S+$/, url) && matches(/^[\x21-\x7e]{20,1000}$/, token);
  console.log(`fleet-bus wake: ${lane} trigger ${configured ? 'configured' : 'not configured'}`);
  let last = -Infinity;
  let hold = 0;
  let timer;
  let latest;
  async function fire() {
    timer = undefined;
    last = Date.now();
    if (!configured) return console.log(`fleet-bus wake: ${lane} trigger not configured`);
    try {
      const response = await fetch(url, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(15_000),
        headers: { Authorization: `Bearer ${token}`, 'anthropic-version': '2023-06-01', 'Content-Type': 'application/json' },
        body: JSON.stringify({ text: latest }),
      });
      await response.body?.cancel();
      if (response.status === 429) hold = Date.now() + Math.min(3600, Number(response.headers.get('retry-after')) || 600) * 1000;
      console.log(`fleet-bus wake: ${lane} status ${response.status}`);
    } catch (error) {
      console.error(`fleet-bus wake: ${lane} failed (${error.name})`);
    }
  }
  return (msg) => {
    if (msg.type === 'fyi' || msg.type === 'ack') return;
    latest = msg.id;
    if (timer) return;
    const now = Date.now();
    timer = setTimeout(fire, Math.max(WAKE_DELAY, last + WAKE_GAP - now, hold - now));
    timer.unref();
  };
}

async function serve() {
  const port = setting('FLEET_BUS_PORT', 14630, 65535);
  const sendLimit = setting('FLEET_BUS_SEND_PER_MIN', 20);
  const requestLimit = setting('FLEET_BUS_REQ_PER_MIN', 120);
  const retentionDays = setting('FLEET_BUS_RETENTION_DAYS', 30, 36_500);
  const dir = process.env.STATE_DIRECTORY || process.env.FLEET_BUS_DATA;
  if (!dir) throw new Error('set STATE_DIRECTORY or FLEET_BUS_DATA');
  const credentials = process.env.CREDENTIALS_DIRECTORY;
  const participants = loadParticipants(credentials ? join(credentials, 'keys.json') : process.env.FLEET_BUS_KEYS_FILE);
  const wake = wakeHook(credentials);
  mkdirSync(dir, { recursive: true, mode: 0o700 });

  const messages = new Map();
  const inboxes = new Map();
  const waiters = new Map();
  const failures = new Map();
  const unfinishedFiles = new Set();
  let directoryNeedsSync = false;
  let fatalBusError;

  function dayFiles() {
    return readdirSync(dir, { withFileTypes: true })
      .filter((file) => file.isFile() && FILE.test(file.name)).map((file) => file.name).sort();
  }

  function removeMessage(id, lane) {
    messages.delete(id);
    inboxes.get(lane)?.delete(id);
  }

  function pendingEntry(id, now) {
    const entry = messages.get(id);
    if (!entry || !expired(entry.msg, now)) return entry;
    removeMessage(id, entry.msg.to);
  }

  function apply(event, day) {
    if (event.op === 'msg') {
      const { msg } = event;
      if (expired(msg)) return;
      messages.set(msg.id, { msg, day });
      if (!inboxes.has(msg.to)) inboxes.set(msg.to, new Set());
      inboxes.get(msg.to).add(msg.id);
    } else {
      const entry = messages.get(event.id);
      if (entry?.msg.to === event.lane) removeMessage(event.id, event.lane);
    }
  }

  function retain() {
    const cutoff = iso(Date.now() - retentionDays * DAY).slice(0, 10);
    const deletedDays = new Set();
    for (const file of dayFiles()) {
      const [, kind, day] = FILE.exec(file);
      if (day >= cutoff) continue;
      try {
        unlinkSync(join(dir, file));
        unfinishedFiles.delete(file);
        if (kind === 'bus') deletedDays.add(day);
        console.log(`fleet-bus retention deleted ${file}`);
      } catch (error) {
        console.error(error.message);
      }
    }
    for (const [id, { msg, day }] of messages) {
      if (deletedDays.has(day)) removeMessage(id, msg.to);
    }
  }

  function replayEventValid(event, batchIds) {
    if (event?.op === 'done') {
      return matches(ID, event.id) && matches(LANE, event.lane) && validTime(event.ts);
    }
    const msg = event?.msg;
    const valid = event?.op === 'msg' && object(msg) && matches(ID, msg.id) && !messages.has(msg.id) && !batchIds?.has(msg.id) &&
      matches(LANE, msg.from) && matches(LANE, msg.to) && validTime(msg.ts) && textValid(msg) &&
      object(msg.refs) && refsValid({ ...msg.refs, branch: msg.refs.branch ?? '', pr: msg.refs.pr ?? '' }) &&
      (msg.reply_to === null || matches(ID, msg.reply_to));
    if (valid) batchIds?.add(msg.id);
    return valid;
  }

  retain();
  let malformed = 0;
  for (const file of dayFiles().filter((name) => name.startsWith('bus-'))) {
    const day = FILE.exec(file)[2];
    const input = createReadStream(join(dir, file));
    let lastByte = 10;
    input.on('data', (chunk) => { lastByte = chunk.at(-1); });
    for await (const line of createInterface({ input, crlfDelay: Infinity })) {
      if (!line.trim()) continue;
      let event;
      try { event = JSON.parse(line); } catch { /* counted below */ }
      if (event?.op === 'batch') {
        const ids = new Set();
        if (Array.isArray(event.events) && event.events.length && event.events.every((item) => replayEventValid(item, ids))) {
          for (const item of event.events) apply(item, day);
        } else malformed++;
      } else if (replayEventValid(event)) apply(event, day);
      else malformed++;
    }
    if (lastByte !== 10) unfinishedFiles.add(file);
  }
  if (malformed) console.error(`fleet-bus replay ignored ${malformed} malformed line(s)`);

  function append(kind, record, day) {
    const file = `${kind}-${day}.jsonl`;
    const path = join(dir, file);
    const prefix = unfinishedFiles.has(file) ? '\n' : '';
    let offset = 0;
    try {
      if (!existsSync(path)) directoryNeedsSync = true;
      const buffer = Buffer.from(prefix + JSON.stringify(record) + '\n');
      const fd = openSync(path, 'a', 0o600);
      try {
        while (offset < buffer.length) {
          const written = writeSync(fd, buffer, offset, buffer.length - offset);
          if (written === 0) throw new Error('append wrote zero bytes');
          offset += written;
        }
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      if (directoryNeedsSync) {
        try {
          const dirFd = openSync(dir, 'r');
          try { fsyncSync(dirFd); } finally { closeSync(dirFd); }
        } catch (error) {
          if (process.platform !== 'win32') throw error;
        }
        directoryNeedsSync = false;
      }
      unfinishedFiles.delete(file);
    } catch (error) {
      // A partial append must stay on its own line when the next write succeeds.
      unfinishedFiles.add(file);
      if (kind === 'bus' && offset > 0) fatalBusError = error;
      throw error;
    }
  }

  function pending(lane, actionable = false) {
    const now = Date.now();
    const result = [];
    for (const id of inboxes.get(lane) ?? []) {
      const msg = pendingEntry(id, now)?.msg;
      if (!msg || (actionable && msg.type === 'fyi')) continue;
      result.push(msg);
    }
    return result.sort((a, b) => a.ts.localeCompare(b.ts));
  }

  function makeMessage(from, to, payload, ts, allocated) {
    let id;
    do {
      id = `${String(Date.parse(ts)).padStart(15, '0')}-${randomBytes(4).toString('hex')}`;
    } while (messages.has(id) || allocated?.has(id));
    allocated?.add(id);
    return { id, ts, from, to, ...payload };
  }

  function save(events, ts) {
    const day = ts.slice(0, 10);
    append('bus', events.length === 1 ? events[0] : { op: 'batch', events }, day);
    for (const event of events) apply(event, day);
    for (const { msg } of events) {
      if (msg && msg.type !== 'fyi') waiters.get(msg.to)?.();
      if (msg) wake(msg);
    }
  }

  function logError(error) {
    console.error(`fleet-bus: ${error.message}`);
  }

  async function handle(req, res) {
    const now = Date.now();
    const queryAt = req.url.indexOf('?');
    const path = queryAt === -1 ? req.url : req.url.slice(0, queryAt);
    const query = queryAt === -1 ? '' : req.url.slice(queryAt + 1);
    const action = path.startsWith('/fleet-bus/v1/') ? path.slice('/fleet-bus/v1/'.length) : '';
    const audit = { ip: clientIp(req), lane: null, action: 'auth' };
    const respond = (status, data, headers = {}, record = true) => {
      if (res.destroyed || res.writableEnded) return;
      if (record) {
        const ts = iso();
        try {
          append('audit', { ts, ...audit, status }, ts.slice(0, 10));
        } catch (error) {
          console.error(`fleet-bus: audit write failed: ${error.message}`);
        }
      }
      res.writeHead(status, { ...HEADERS, ...headers });
      res.end(JSON.stringify(data));
    };
    const ok = (data = {}) => respond(200, { ok: true, ...data });
    const fail = (status, error, headers = {}, record = true) => respond(status, { ok: false, error }, headers, record);
    const restarting = () => fail(503, 'restarting', { Connection: 'close' }, false);
    const rateLimited = (ms, record = true) => {
      const retry = seconds(ms);
      respond(429, { ok: false, error: 'rate limited', retry_after_s: retry }, { 'Retry-After': retry }, record);
    };
    const internal = (error) => {
      logError(error);
      if (error === fatalBusError) {
        console.error('fleet-bus: bus log write failed after partial or unsynced write; exiting so systemd restarts and replays the log');
        const exit = () => process.exit(1);
        res.once('finish', exit);
        res.once('close', exit);
        setTimeout(exit, 1000);
        return fail(500, 'internal', { Connection: 'close' });
      }
      fail(500, 'internal');
    };

    try {
      if (fatalBusError) return restarting();
      if (path === '/fleet-bus/health') {
        if (req.method !== 'GET') return fail(405, 'method not allowed', { Allow: 'GET' }, false);
        return respond(200, { ok: true }, {}, false);
      }

      if (!METHODS.has(action)) return fail(404, 'not found', {}, false);
      const key = /^Bearer (\S+)$/i.exec(req.headers.authorization ?? '')?.[1];
      let participant;
      if (key && key.length <= 200) {
        const digest = sha256(key);
        for (const candidate of participants.values()) {
          if (timingSafeEqual(digest, candidate.hash)) participant = candidate;
        }
      }
      if (!participant) {
        const failure = failures.get(audit.ip);
        if (failure?.until > now) return rateLimited(failure.until - now, false);
        const recent = failure ?? { attempts: [], until: 0 };
        prune(recent.attempts, now);
        recent.attempts.push(now);
        failures.set(audit.ip, recent);
        if (recent.attempts.length > 10) {
          recent.until = now + MINUTE;
          return rateLimited(MINUTE);
        }
        return fail(401, 'unauthorized');
      }

      const { lane, name, requests, sends } = participant;
      Object.assign(audit, { lane, action });
      participant.lastSeen = now;
      prune(requests, now);
      if (requests.length >= requestLimit) return rateLimited(requests[0] + MINUTE - now);
      requests.push(now);
      const method = METHODS.get(action);
      if (req.method !== method) return fail(405, 'method not allowed', { Allow: method });
      const body = method === 'POST' ? await jsonBody(req, audit) : undefined;
      if (res.destroyed) return;
      if (fatalBusError) return restarting();
      const params = new URLSearchParams(query);
      const writeTime = iso();

      if (action === 'poll') return ok({ lane, messages: pending(lane) });
      if (action === 'whoami' || action === 'lanes') {
        const visible = participant.seeOnly ? [lane, ...(participant.sendTo ?? [])] : [...participants.keys()];
        if (action === 'whoami') return ok({ lane, name, lanes: visible });
        return ok({ lanes: visible.map((id) => participants.get(id)).map((item) => ({
          lane: item.lane, name: item.name,
          online: waiters.has(item.lane) || (item.lastSeen !== null && now - item.lastSeen < 90_000),
          last_seen: item.lastSeen === null ? null : iso(item.lastSeen),
          pending: pending(item.lane, true).length,
        })) });
      }
      if (action === 'wait') {
        if (waiters.has(lane)) return fail(409, 'already listening');
        const ready = pending(lane, true);
        if (ready.length) return ok({ messages: ready });
        const value = Number(params.get('timeout') || 50);
        const timeout = Math.min(55, Math.max(1, Number.isNaN(value) ? 50 : value));
        const finish = (expired = false) => {
          cleanup();
          try {
            if (expired) respond(200, { ok: true, messages: [] }, {}, false);
            else ok({ messages: pending(lane, true) });
          } catch (error) {
            internal(error);
          }
        };
        const timer = setTimeout(() => finish(true), timeout * 1000);
        const cleanup = () => {
          clearTimeout(timer);
          waiters.delete(lane);
          res.off('close', cleanup);
        };
        waiters.set(lane, finish);
        res.once('close', cleanup);
        return;
      }

      const id = action === 'read' ? params.get('id') : body.id;
      if (action !== 'send') {
        if (!matches(ID, id)) return fail(404, 'not found');
        audit.id = id;
        const entry = pendingEntry(id);
        if (!entry || (entry.msg.to !== lane && !(action === 'read' && entry.msg.from === lane))) {
          return fail(404, 'not found');
        }
        if (action === 'read') return ok({ message: entry.msg });
        const done = { op: 'done', id, lane, ts: writeTime };
        if (action === 'done') {
          save([done], writeTime);
          return ok();
        }
        const original = entry.msg;
        // A non-FYI ack sends caller-controlled text back to the original sender.
        if (original.type !== 'fyi') {
          guardOutbound(participant, { to: original.from, topic: original.topic }, audit);
          guardInbound(participants.get(original.from), lane, audit);
        }
        const ack = {
          type: 'ack', topic: original.topic, subject: `ack: ${original.subject}`.slice(0, 200),
          body: body.body === undefined ? `Received and processing (${original.type}) from ${original.from}.` : body.body,
          authorized: false, refs: { branch: null, pr: null, paths: [] }, reply_to: id,
        };
        if (!string(ack.body, 8000)) return fail(400, 'invalid body');
        Object.assign(audit, { to: original.from, type: ack.type, topic: ack.topic });
        guardSecrets(ack, audit);
        const at = Date.now();
        prune(sends, at);
        if (sends.length >= sendLimit) return rateLimited(sends[0] + MINUTE - at);
        if (original.type === 'fyi') {
          save([done], writeTime);
        } else {
          if (pending(original.from).length >= MAX_PENDING) return fail(507, 'recipient inbox full');
          const msg = makeMessage(lane, original.from, ack, writeTime);
          save([{ op: 'msg', msg }, done], writeTime);
        }
        sends.push(at);
        return ok();
      }

      if (Object.hasOwn(body, 'from') && body.from !== lane) {
        audit.action = 'spoof';
        return fail(403, "from does not match your key's lane");
      }
      const { to, type = 'task', topic, subject, authorized = false, refs = {}, reply_to, body: messageBody } = body;
      // Check before recipient lookup so hidden and nonexistent lanes look alike.
      guardOutbound(participant, body, audit);
      if (to !== 'all') {
        const recipient = participants.get(to);
        if (!recipient) return fail(400, 'unknown recipient');
        guardInbound(recipient, lane, audit);
      }
      if (!textValid({ type, topic, subject, body: messageBody, authorized })) return fail(400, 'invalid message fields');
      if (!refsValid(refs)) return fail(400, 'invalid refs');
      if (reply_to !== undefined && !matches(ID, reply_to)) return fail(400, 'invalid reply_to');
      Object.assign(audit, { to, type, topic });
      const payload = {
        type, topic, subject, authorized,
        refs: { branch: refs.branch ?? null, pr: refs.pr ?? null, paths: refs.paths ?? [] },
        reply_to: reply_to ?? null, body: messageBody,
      };
      guardSecrets(payload, audit);
      const recipients = to === 'all'
        ? [...participants.values()].filter((other) => other.lane !== lane && !other.seeOnly).map((other) => other.lane)
        : [to];
      const at = Date.now();
      prune(sends, at);
      if (sends.length >= sendLimit) return rateLimited(sends[0] + MINUTE - at);
      if (recipients.some((recipient) => pending(recipient).length >= MAX_PENDING)) return fail(507, 'recipient inbox full');
      const allocated = new Set();
      const events = recipients.map((recipient) => ({ op: 'msg', msg: makeMessage(lane, recipient, payload, writeTime, allocated) }));
      if (events.length) save(events, writeTime);
      sends.push(at);
      if (events.length === 1) audit.id = events[0].msg.id;
      return ok({ ids: events.map(({ msg }) => msg.id) });
    } catch (error) {
      if (error === fatalBusError) return internal(error);
      if (res.destroyed) return;
      if (fatalBusError) return restarting();
      if (error instanceof HttpError) {
        return fail(error.status, error.message, error.status === 413 ? { Connection: 'close' } : {});
      }
      internal(error);
    }
  }

  const server = http.createServer({ headersTimeout: 10_000, requestTimeout: 15_000, connectionsCheckingInterval: 1000 }, handle);
  server.maxHeadersCount = 50;
  server.on('clientError', (error, socket) => {
    if (error.code === 'ECONNRESET' || !socket.writable) return socket.destroy();
    const status = error.code === 'ERR_HTTP_REQUEST_TIMEOUT' ? 408 : error.code === 'HPE_HEADER_OVERFLOW' ? 431 : 400;
    const headers = Object.entries(HEADERS).map(([name, value]) => `${name}: ${value}\r\n`).join('');
    socket.end(`HTTP/1.1 ${status} ${http.STATUS_CODES[status]}\r\n${headers}Connection: close\r\n\r\n` +
      JSON.stringify({ ok: false, error: http.STATUS_CODES[status].toLowerCase() }));
  });
  setInterval(() => {
    try { retain(); } catch (error) { logError(error); }
  }, 6 * 60 * MINUTE).unref();
  setInterval(() => {
    const now = Date.now();
    for (const [ip, failure] of failures) {
      if (failure.until <= now && failure.attempts.at(-1) <= now - MINUTE) failures.delete(ip);
    }
  }, MINUTE).unref();
  server.listen(port, HOST, () => {
    console.log(`fleet-bus listening on ${HOST}:${port} (${participants.size} participants, ${messages.size} messages loaded)`);
  });
}

try {
  if (process.argv[2] === 'hash') {
    const key = readFileSync(0, 'utf8').trim();
    if (key.length < 40) throw new Error('key must be at least 40 characters');
    console.log(sha256(key).toString('hex'));
  } else {
    await serve();
  }
} catch (error) {
  console.error(`fleet-bus: ${error.message}`);
  process.exitCode = 1;
}
