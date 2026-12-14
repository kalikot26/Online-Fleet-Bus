import http from 'node:http';
import https from 'node:https';
import {
  createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, randomBytes, timingSafeEqual,
} from 'node:crypto';
import { lookup as dnsLookup } from 'node:dns';
import { closeSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { BlockList, isIP } from 'node:net';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const HOST = '127.0.0.1';
const ISSUER = 'https://fleet.asrielchase.online';
const PREFIX = '/fleet-mcp';
const RESOURCE = ISSUER + PREFIX + '/mcp';
const PROTECTED_METADATA = '/.well-known/oauth-protected-resource';
const RESOURCE_METADATA = PROTECTED_METADATA + PREFIX + '/mcp';
const SCOPE = 'fleet';
const MODERN = '2026-07-28';
const LEGACY = ['2025-11-25', '2025-06-18', '2025-03-26'];
const VERSIONS = [MODERN, ...LEGACY];
const MCP_META = 'io.modelcontextprotocol/';
const SERVER_INFO = { name: 'fleet-mcp', version: '1.1.0' };
const CAPABILITIES = { tools: {}, events: {} };
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
const FAMILY_LIFETIME = 90 * DAY;
const REFRESH_GRACE = 30_000;
const PAIRING_TTL = 10 * MINUTE;
const MAX_PAIRINGS = 256;
const MAX_PAIRINGS_PER_IP = 3;
const PAIRING_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const MAX_BODY = 32_768;
const MAX_BUS_BODY = 9 * 1024 * 1024;
const MAX_BUS_REQUEST = 16_384;
const MAX_IPS = 4096;
const MAX_REDEEMED_CODES = 4096;
const MAX_VERIFIED_TOKENS = 4096;
const AUTH_LIMIT = 10;
const EVENT = 'fleet.mail';
const MAX_SUBSCRIPTIONS = 5;
const MAX_VERIFIED_PER_FAMILY = 10;
const MAX_VERIFIED = 1024;
const MAX_CALLBACK_URL = 4096;
const MAX_CALLBACK_BODY = 256 * 1024;
const CALLBACK_TIMEOUT = 10_000;
const SECRET_OVERLAP = 10 * MINUTE;
const RETRY_DELAYS = [0, 5_000, 30_000, 120_000, 480_000];
const LANE = /^[a-z0-9][a-z0-9-]{0,39}$/;
const MESSAGE_ID = /^\d{15}-[a-f0-9]{8}$/;
const BASE64URL = /^[A-Za-z0-9_-]+$/;
const VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;
const WEBHOOK_SECRET = /^whsec_([A-Za-z0-9+/_-]+)(={0,2})$/;
const FORWARDED = ['x-forwarded-proto', 'x-real-ip', 'x-forwarded-for', 'cf-connecting-ip'];
const HEADERS = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'origin' };
const JSON_TYPE = 'application/json; charset=utf-8';
const GRANT_TYPES = ['authorization_code', 'refresh_token'];
const RESPONSE_TYPES = ['code'];
const SERVER_METADATA = {
  issuer: ISSUER,
  authorization_endpoint: ISSUER + PREFIX + '/authorize',
  token_endpoint: ISSUER + PREFIX + '/token',
  registration_endpoint: ISSUER + PREFIX + '/register',
  response_types_supported: RESPONSE_TYPES,
  grant_types_supported: GRANT_TYPES,
  token_endpoint_auth_methods_supported: ['none'],
  code_challenge_methods_supported: ['S256'],
  scopes_supported: [SCOPE],
  authorization_response_iss_parameter_supported: true,
};
const RESOURCE_DOCUMENT = {
  resource: RESOURCE, authorization_servers: [ISSUER], bearer_methods_supported: ['header'], scopes_supported: [SCOPE],
};
const BUS_ERRORS = new Set([
  'unauthorized', 'forbidden', 'not found', 'rate limited', 'method not allowed', 'invalid body',
  'invalid JSON', 'body must be a JSON object', 'body too large', 'Content-Type must be application/json',
  'unknown recipient', 'invalid message fields', 'invalid refs', 'invalid reply_to', 'recipient inbox full',
  'internal', 'restarting', "from does not match your key's lane",
  'recipient not allowed for this lane', 'topic not allowed for this lane', 'authorized not allowed for this lane',
  'recipient not reachable from this lane',
]);
const PRIVATE_RANGES = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4], ['255.255.255.255', 32],
  ['::', 128], ['::1', 128], ['::ffff:0:0', 96], ['64:ff9b::', 96], ['100::', 64], ['2001::', 23], ['2001:db8::', 32],
  ['2002::', 16], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8],
];
// One list per family: a BlockList holding ::ffff:0:0/96 matches every IPv4 address as IPv4-mapped.
const BLOCKED = { ipv4: new BlockList(), ipv6: new BlockList() };
for (const [network, prefix] of PRIVATE_RANGES) {
  const family = isIP(network) === 6 ? 'ipv6' : 'ipv4';
  BLOCKED[family].addSubnet(network, prefix, family);
}

const idSchema = { type: 'string', pattern: '^\\d{15}-[a-f0-9]{8}$' };
const bodySchema = { type: 'string', maxLength: 8000 };
const refSchema = { type: 'string', maxLength: 300 };
const schema = (properties = {}, required = []) => ({ type: 'object', properties, required, additionalProperties: false });
const TOOLS = [
  { name: 'whoami', description: "Show this connector's Fleet Bus lane, identity and allowed recipients.", inputSchema: schema() },
  { name: 'poll', description: 'List pending messages for this lane.', inputSchema: schema() },
  { name: 'read', description: 'Read an accessible pending message by ID.', inputSchema: schema({ id: idSchema }, ['id']) },
  { name: 'send', description: 'Send a message to one of the lanes this connector may reach (see whoami peers).', inputSchema: schema({
    to: { type: 'string', pattern: LANE.source },
    topic: { type: 'string', enum: ['deployment', 'staging-deploy', 'migrations', 'fixes', 'work'] },
    subject: { type: 'string', minLength: 1, maxLength: 200 },
    type: { type: 'string', enum: ['task', 'correction', 'report', 'ack', 'gate', 'blocked', 'note', 'fyi'], default: 'task' },
    body: bodySchema,
    reply_to: idSchema,
    branch: refSchema,
    pr: refSchema,
    paths: { type: 'array', items: refSchema, maxItems: 20 },
  }, ['to', 'topic', 'subject', 'body']) },
  { name: 'ack', description: 'Acknowledge a pending message and close it. The receipt body is optional. ' +
    'The receipt goes to the sender, so it must be one of this connector\'s peers; use done to close other messages.',
    inputSchema: schema({ id: idSchema, body: bodySchema }, ['id']) },
  { name: 'done', description: 'Close a pending message without sending a receipt.', inputSchema: schema({ id: idSchema }, ['id']) },
];
const TOOL_MAP = new Map(TOOLS.map((tool) => [tool.name, tool]));
const EVENTS = [{
  name: EVENT,
  description: "New mail is waiting in this connector's Fleet Bus inbox. Call poll or read with the id to fetch it.",
  delivery: ['webhook'],
  inputSchema: schema(),
  payloadSchema: schema({ id: idSchema }, ['id']),
}];

const object = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const own = (record, key) => (typeof key === 'string' && Object.hasOwn(record, key) ? record[key] : undefined);
const matches = (pattern, value) => typeof value === 'string' && pattern.test(value);
const sha256 = (value) => createHash('sha256').update(value).digest();
const digest64 = (value) => sha256(value).toString('base64url');
const derive = (secret, purpose, salt = Buffer.alloc(0)) => hkdfSync('sha256', secret, salt, `fleet-mcp/v1/${purpose}`, 32);
const log = (entry) => console.log(JSON.stringify({ ts: new Date().toISOString(), ...entry }));
const escapeHtml = (value) => value.replace(/[&<>"']/g, (char) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
})[char]);

export const adminToken = (secret) => Buffer.from(derive(secret, 'admin')).toString('base64url');

class HttpError extends Error {
  constructor(status, error) {
    super(error);
    this.status = status;
  }
}

function setting(name, fallback, max, min = 1) {
  const value = Number(process.env[name] ?? fallback);
  if (!Number.isSafeInteger(value) || value < min || value > max) throw new Error(`invalid ${name}`);
  return value;
}

function loadSecret() {
  const directory = process.env.CREDENTIALS_DIRECTORY;
  if (!directory) throw new Error('missing token-secret credential directory');
  try { return readFileSync(join(directory, 'token-secret')); }
  catch { throw new Error('cannot read token-secret credential'); }
}

function busOrigin() {
  let url;
  try { url = new URL(process.env.FLEET_BUS_UPSTREAM ?? `http://${HOST}:14630`); }
  catch { throw new Error('invalid FLEET_BUS_UPSTREAM'); }
  if (url.protocol !== 'http:' || ![HOST, '[::1]'].includes(url.hostname) || url.username || url.password ||
      url.pathname !== '/' || url.search || url.hash) throw new Error('FLEET_BUS_UPSTREAM must be a loopback HTTP origin');
  return url.origin;
}

function clientIp(req) {
  const peer = req.socket.remoteAddress;
  const realIp = req.headers['x-real-ip'];
  return peer === HOST && typeof realIp === 'string' && !realIp.includes('%') && isIP(realIp) ? realIp : peer;
}

function allowedRedirect(uri) {
  if (typeof uri !== 'string' || uri.length > 512 || /[\s\\\x00-\x1f\x7f#]/.test(uri) || !/^https?:\/\/[^/]/i.test(uri)) return false;
  try {
    const url = new URL(uri);
    return !url.username && !url.password && (url.protocol === 'https:' ||
      (url.protocol === 'http:' && ['localhost', HOST].includes(url.hostname)));
  } catch { return false; }
}

function validResource(value) {
  // Older clients omit the indicator. This issuer serves one resource only.
  return value === undefined || value.replace(/^https:\/\/[^/]+/i, (origin) => origin.toLowerCase()) === RESOURCE;
}

function decode(value, max) {
  if (!matches(BASE64URL, value) || value.length > max) return null;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.toString('base64url') === value ? bytes : null;
}

// Standard or URL-safe base64, padded or not; the decoded key must be 24-64 bytes and canonically encoded.
function webhookKey(secret) {
  const match = WEBHOOK_SECRET.exec(typeof secret === 'string' ? secret : '');
  if (!match) return null;
  const encoded = match[1].replace(/-/g, '+').replace(/_/g, '/');
  if (match[2] && (encoded.length + match[2].length) % 4) return null;
  const bytes = Buffer.from(encoded, 'base64');
  return bytes.toString('base64').replace(/=+$/, '') === encoded && bytes.length >= 24 && bytes.length <= 64 ? bytes : null;
}

const loopbackHost = (hostname) => ['127.0.0.1', '[::1]', 'localhost'].includes(hostname);
const loopbackAddress = (address) => address === '::1' || /^(::ffff:)?127\./.test(address);
export const blocked = (address) => {
  const family = isIP(address) === 6 ? 'ipv6' : 'ipv4';
  return BLOCKED[family].check(address, family);
};

function callbackUrl(value, allowLoopback) {
  if (typeof value !== 'string' || value.length > MAX_CALLBACK_URL || value.includes('#')) return null;
  let url;
  try { url = new URL(value); } catch { return null; }
  const loopback = allowLoopback && loopbackHost(url.hostname);
  const literal = url.hostname.replace(/^\[(.*)\]$/, '$1');
  if (!(url.protocol === 'https:' || (url.protocol === 'http:' && loopback)) || url.username || url.password ||
      !url.hostname || (isIP(literal) && blocked(literal) && !loopback)) return null;
  return url;
}

function credentials(secret) {
  // A restart clears redemption tracking, so codes from the previous process must also expire.
  const keys = { code: derive(secret, 'code', randomBytes(32)) };
  for (const purpose of ['client', 'access', 'refresh', 'state', 'subscription', 'event']) keys[purpose] = derive(secret, purpose);
  const sign = (value) => createHmac('sha256', keys.client).update(value).digest();
  const tag = (purpose, prefix, value) => prefix + createHmac('sha256', keys[purpose]).update(value).digest('base64url').slice(0, 32);
  return {
    clientId(redirects) {
      const data = Buffer.from(JSON.stringify(redirects)).toString('base64url');
      return `${data}.${sign(data).toString('base64url')}`;
    },
    redirects(id) {
      if (typeof id !== 'string' || id.length > 4096) return null;
      const [data, signature, extra] = id.split('.');
      const mac = decode(signature, 43);
      const bytes = decode(data, 4052);
      if (extra !== undefined || mac?.length !== 32 || !bytes || !timingSafeEqual(mac, sign(data))) return null;
      return JSON.parse(bytes);
    },
    seal(purpose, data, ttl) {
      const iv = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', keys[purpose], iv);
      const ciphertext = Buffer.concat([cipher.update(JSON.stringify({ ...data, aud: RESOURCE, exp: Date.now() + ttl })), cipher.final()]);
      return Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString('base64url');
    },
    open(purpose, value) {
      const bytes = decode(value, 4096);
      if (!bytes || bytes.length <= 28) return null;
      try {
        const decipher = createDecipheriv('aes-256-gcm', keys[purpose], bytes.subarray(0, 12));
        decipher.setAuthTag(bytes.subarray(12, 28));
        const data = JSON.parse(Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]));
        return data.exp > Date.now() && data.aud === RESOURCE ? data : null;
      } catch { return null; }
    },
    laneKey: (identity) => 'fbk_' + Buffer.from(derive(secret, `lane-key/${identity}`)).toString('base64url'),
    subscriptionId: (family, url) => tag('subscription', 'sub_', JSON.stringify([family, url, EVENT, {}])),
    eventId: (subscription, message) => tag('event', 'evt_', `${subscription}\n${message}`),
  };
}

function validState(data) {
  const int = Number.isSafeInteger;
  const text = (value) => typeof value === 'string';
  const all = (record, check) => object(record) && Object.values(record).every((value) => object(value) && check(value));
  return object(data) && data.v === 1 &&
    all(data.identities, (item) => matches(LANE, item.lane) && Array.isArray(item.peers) &&
      item.peers.every((lane) => matches(LANE, lane)) && typeof item.enabled === 'boolean' && int(item.gen) && text(item.created)) &&
    all(data.grants, (item) => text(item.identity) && int(item.gen) && text(item.client) && int(item.n) &&
      int(item.rotatedAt) && int(item.idleUntil) && int(item.notAfter)) &&
    all(data.subscriptions, (item) => text(item.identity) && int(item.gen) && text(item.fam) && text(item.rid) && int(item.rev) &&
      text(item.url) && item.name === EVENT &&
      text(item.secret) && int(item.expires) &&
      (item.previous === null || (object(item.previous) && text(item.previous.secret) && int(item.previous.until)))) &&
    object(data.verified) && Object.values(data.verified).every(int);
}

function stateStore() {
  const dir = process.env.STATE_DIRECTORY || process.env.FLEET_MCP_STATE;
  if (!dir) throw new Error('set STATE_DIRECTORY or FLEET_MCP_STATE');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = join(dir, 'gateway-state.json');
  let state;
  try { state = JSON.parse(readFileSync(file, 'utf8')); }
  catch (error) {
    if (error.code === 'ENOENT') state = { v: 1, identities: {}, grants: {}, subscriptions: {}, verified: {} };
    else if (error instanceof SyntaxError) state = null;
    else throw new Error('cannot read gateway state');
  }
  if (!validState(state)) throw new Error('malformed gateway-state.json; restore it from backup or move it aside');
  const save = () => {
    const temp = `${file}.tmp`;
    const fd = openSync(temp, 'w', 0o600);
    try {
      writeFileSync(fd, JSON.stringify(state));
      fsyncSync(fd);
    } finally { closeSync(fd); }
    renameSync(temp, file);
    try {
      const dirFd = openSync(dir, 'r');
      try { fsyncSync(dirFd); } finally { closeSync(dirFd); }
    } catch { /* best effort; Windows cannot fsync a directory */ }
  };
  return { state, save };
}

async function bodyText(req, type) {
  if (req.headers['content-type']?.split(';')[0].trim().toLowerCase() !== type) throw new HttpError(415, 'invalid_request');
  if (Number(req.headers['content-length']) > MAX_BODY) throw new HttpError(413, 'invalid_request');
  const chunks = [];
  let bytes = 0;
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    bytes += chunk.length;
    if (bytes > MAX_BODY) throw new HttpError(413, 'invalid_request');
    chunks.push(chunk);
  }
  try { return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)); }
  catch { throw new HttpError(400, 'invalid_request'); }
}

function params(query) {
  const fields = Object.create(null);
  for (const [name, value] of new URLSearchParams(query)) {
    if (Object.hasOwn(fields, name)) throw new HttpError(400, 'invalid_request');
    fields[name] = value;
  }
  return fields;
}

function pairingPage(pending) {
  return `<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Fleet Bus sign-in</title>
<main><h1>Fleet Bus sign-in</h1>
<p>${escapeHtml(pending.origin)} is asking to use a Fleet Bus lane.</p>
<p>Pairing code: <strong>${escapeHtml(pending.pairing)}</strong></p>
<p>Ask the Fleet Bus admin to approve this code, then press Continue. The code expires in 10 minutes.</p>
<form method="post" action="${PREFIX}/authorize" autocomplete="off">
<input type="hidden" name="request" value="${escapeHtml(pending.handle)}">
<button type="submit">Continue</button>
</form></main></html>`;
}

function validArgs(input, value) {
  if (input.type === 'object') return object(value) && input.required.every((key) => Object.hasOwn(value, key)) &&
    Object.entries(value).every(([key, field]) => Object.hasOwn(input.properties, key) && validArgs(input.properties[key], field));
  if (input.type === 'array') return Array.isArray(value) && value.length <= input.maxItems &&
    value.every((item) => validArgs(input.items, item));
  if (typeof value !== input.type) return false;
  return input.type !== 'string' || (value.length >= (input.minLength ?? 0) && value.length <= (input.maxLength ?? Infinity) &&
    (!input.enum || input.enum.includes(value)) && (!input.pattern || new RegExp(input.pattern).test(value)));
}

async function busJson(response) {
  const reader = response.body?.getReader();
  if (!reader) return null;
  const chunks = [];
  let bytes = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.length;
    if (bytes > MAX_BUS_BODY) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); }
  catch { return null; }
}

function busBody(action, args) {
  if (action === 'send') {
    const { branch, pr, paths, ...fields } = args;
    return JSON.stringify({ ...fields, refs: { branch, pr, paths } });
  }
  return action === 'ack' || action === 'done' ? JSON.stringify(args) : undefined;
}

async function busRequest(upstream, action, key, ip, args = {}) {
  let endpoint = `/fleet-bus/v1/${action}`;
  const headers = { Authorization: `Bearer ${key}`, 'X-Real-IP': ip };
  if (action === 'read') endpoint += `?${new URLSearchParams({ id: args.id })}`;
  const body = busBody(action, args);
  if (body) headers['Content-Type'] = 'application/json';
  const signal = AbortSignal.timeout(7500);
  try {
    const response = await fetch(upstream + endpoint, {
      headers, method: body ? 'POST' : 'GET', body, redirect: 'manual', signal,
    });
    const data = await busJson(response);
    if (response.ok && object(data) && data.ok === true) return { data };
    let error = 'upstream_error';
    if (BUS_ERRORS.has(data?.error)) error = data.error;
    else if (response.status === 422 && matches(/^refused: looks like a secret \(/, data?.error)) error = 'secret_refused';
    return { status: response.ok ? 502 : response.status, error };
  } catch {
    return signal.aborted ? { status: 504, error: 'upstream_timeout' } : { status: 502, error: 'upstream_error' };
  }
}

function toolResult(data, isError = false) {
  return { content: [{ type: 'text', text: JSON.stringify(data) }], ...(isError ? { isError: true } : {}) };
}

function mcpName(header) {
  const encoded = /^=\?base64\?([A-Za-z0-9+/=]+)\?=$/.exec(header ?? '');
  if (!encoded) return header;
  const bytes = Buffer.from(encoded[1], 'base64');
  if (bytes.toString('base64') !== encoded[1]) return null;
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
  catch { return null; }
}

// Connects only to the address checked here, while TLS still verifies the hostname.
function safeLookup(allowLoopback) {
  return (hostname, options, callback) => dnsLookup(hostname, { all: true }, (error, addresses) => {
    if (error) return callback(error);
    if (!addresses.length || addresses.some(({ address }) => blocked(address) && !(allowLoopback && loopbackAddress(address)))) {
      return callback(Object.assign(new Error('blocked address'), { code: 'EBLOCKED' }));
    }
    const [first] = addresses;
    return options?.all ? callback(null, [first]) : callback(null, first.address, first.family);
  });
}

function postWebhook(url, { webhookId, subscription, body, keys, signal, allowLoopback }) {
  const ts = String(Math.floor(Date.now() / 1000));
  const signature = keys.map((key) => 'v1,' + createHmac('sha256', key).update(`${webhookId}.${ts}.${body}`).digest('base64')).join(' ');
  const target = new URL(url);
  const transport = target.protocol === 'https:' ? https : allowLoopback ? http : null;
  if (!transport) return Promise.reject(Object.assign(new Error('blocked address'), { code: 'EBLOCKED' }));
  return new Promise((resolve, reject) => {
    const req = transport.request(target, {
      method: 'POST', agent: false, signal, lookup: safeLookup(allowLoopback),
      headers: {
        'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), 'User-Agent': 'fleet-mcp',
        'webhook-id': webhookId, 'webhook-timestamp': ts, 'webhook-signature': signature, 'X-MCP-Subscription-Id': subscription,
      },
    }, (res) => {
      const chunks = [];
      let bytes = 0;
      res.on('data', (chunk) => {
        bytes += chunk.length;
        if (bytes <= MAX_CALLBACK_BODY) chunks.push(chunk);
      });
      res.on('end', () => resolve({ status: res.statusCode, body: bytes <= MAX_CALLBACK_BODY ? Buffer.concat(chunks) : null }));
      res.on('error', reject);
    });
    req.on('error', reject);
    req.end(body);
  });
}

function failureReason(error, timedOut) {
  if (timedOut) return 'timeout';
  if (error.code === 'EBLOCKED') return 'blocked_address';
  if (/^(ERR_TLS|ERR_SSL|ERR_OSSL|CERT_|UNABLE_TO_|DEPTH_ZERO|SELF_SIGNED|HOSTNAME_MISMATCH)/.test(error.code ?? '')) return 'tls_error';
  return 'connection_refused';
}

const statusReason = (status) => (status >= 500 ? 'http_5xx' : status >= 400 ? 'http_4xx' : 'challenge_failed');

export async function serve(secret = loadSecret(), port = setting('FLEET_MCP_PORT', 14631, 65535), options = {}) {
  if (secret.length < 32) throw new Error('token-secret credential must contain at least 32 bytes');
  const upstream = busOrigin();
  const ttl = setting('FLEET_MCP_ACCESS_TTL_S', 600, 3600);
  const idle = setting('FLEET_MCP_REFRESH_IDLE_S', 2_592_000, 7_776_000) * 1000;
  const eventPoll = setting('FLEET_MCP_EVENT_POLL_S', 10, 300) * 1000;
  const allowLoopback = options.allowLoopbackCallbacks === true;
  const retryDelays = options.retryDelaysMs ?? RETRY_DELAYS;
  const { state, save } = stateStore();
  const tokens = credentials(secret);
  const adminDigest = sha256(adminToken(secret));
  const redeemed = new Map();
  const limits = new Map();
  const pairings = new Map();
  const verifiedTokens = new Map();
  const notified = new Map();
  const inflight = new Set();
  const aborts = new Map();

  let dirty = false;

  // Credentials and acceptances go out only after the state that backs them is on disk.
  function persist() {
    try {
      save();
      if (dirty) log({ action: 'state', reason: 'save_recovered' });
      dirty = false;
    } catch {
      dirty = true;
      log({ action: 'state', reason: 'save_failed' });
      throw new HttpError(503, 'temporarily_unavailable');
    }
  }
  const persistLater = () => {
    try { persist(); } catch { /* dirty stays set; the minute timer retries */ }
  };

  const enabled = (id, gen) => {
    const identity = own(state.identities, id);
    return identity?.enabled && identity.gen === gen ? identity : null;
  };
  // Re-read after every await: the identity, its generation and the token's refresh family must all still hold.
  const current = (access, now = Date.now()) => {
    const identity = enabled(access.sub, access.gen);
    const family = identity && own(state.grants, access.fam);
    return family && family.identity === access.sub && family.client === access.client &&
      now < family.idleUntil && now < family.notAfter ? identity : null;
  };
  // A subscription belongs to one grant family and lives only while that family and its identity do.
  const liveRow = (sub, now = Date.now()) => {
    const family = sub && own(state.grants, sub.fam);
    return Boolean(family && sub.expires > now && enabled(sub.identity, sub.gen) && family.identity === sub.identity &&
      now < family.idleUntil && now < family.notAfter);
  };
  const dropSubscriptions = (keep) => {
    let dropped = 0;
    for (const [subscription, sub] of Object.entries(state.subscriptions)) {
      if (keep(sub)) continue;
      delete state.subscriptions[subscription];
      notified.delete(sub.rid);
      dropped++;
    }
    return dropped;
  };
  // Verified-callback keys are `${family}.${sha256(url)}`, so a family's entries can be counted and dropped.
  const verifiedKey = (fam, url) => `${fam}.${digest64(url)}`;
  const verifiedOf = (fam) => Object.keys(state.verified).filter((key) => key.startsWith(`${fam}.`));
  const pruneVerified = (now) => {
    let changed = false;
    for (const [key, until] of Object.entries(state.verified)) {
      if (until <= now || !Object.hasOwn(state.grants, key.split('.')[0])) changed = delete state.verified[key];
    }
    return changed;
  };
  // Everything that belongs to a grant family ends with it.
  const endFamily = (fam) => {
    delete state.grants[fam];
    dropSubscriptions((sub) => sub.fam !== fam);
    for (const key of verifiedOf(fam)) delete state.verified[key];
  };
  const abortFor = (id) => {
    if (!aborts.has(id)) aborts.set(id, new AbortController());
    return aborts.get(id).signal;
  };

  function prune(now) {
    for (const [code, expires] of redeemed) if (expires <= now) redeemed.delete(code);
    for (const [ip, window] of limits) if (window.until <= now) limits.delete(ip);
    for (const [handle, pending] of pairings) if (pending.expires <= now) pairings.delete(handle);
    for (const [hash, entry] of verifiedTokens) if (entry.until <= now) verifiedTokens.delete(hash);
  }

  function pruneState(now) {
    let changed = false;
    for (const [fam, grant] of Object.entries(state.grants)) {
      if (grant.idleUntil > now && grant.notAfter > now) continue;
      endFamily(fam);
      changed = true;
    }
    if (dropSubscriptions((sub) => liveRow(sub, now))) changed = true;
    if (pruneVerified(now)) changed = true;
    const rids = new Set(Object.values(state.subscriptions).map((sub) => sub.rid));
    for (const rid of notified.keys()) if (!rids.has(rid)) notified.delete(rid);
    if (changed || dirty) persistLater();
  }

  function retryAfter(ip, action, now) {
    let window = limits.get(ip);
    if (!window || window.until <= now) {
      if (limits.size >= MAX_IPS) prune(now);
      if (limits.size >= MAX_IPS) return 60;
      window = { until: now + MINUTE, authorize: 0, token: 0 };
      limits.set(ip, window);
    }
    return ++window[action] > AUTH_LIMIT ? Math.ceil((window.until - now) / 1000) : 0;
  }

  function revoke(id) {
    const identity = state.identities[id];
    identity.enabled = false;
    identity.gen++;
    // Count the identity's rows before its families end and take their rows with them.
    const subscriptions = dropSubscriptions((sub) => sub.identity !== id);
    let grants = 0;
    for (const [fam, grant] of Object.entries(state.grants)) {
      if (grant.identity !== id) continue;
      endFamily(fam);
      grants++;
    }
    for (const [hash, entry] of verifiedTokens) if (entry.identity === id) verifiedTokens.delete(hash);
    aborts.get(id)?.abort();
    aborts.delete(id);
    // Containment above stays even if the write fails; the operator must see that it is not durable.
    try { persist(); } catch { return [503, { error: 'revoked_in_memory_not_persisted' }]; }
    return [200, { identity: id, grants, subscriptions }];
  }

  function adminOp(body, audit) {
    const now = Date.now();
    const pendingByCode = (code) => typeof code === 'string' && [...pairings.values()].find((pending) =>
      pending.pairing === code.trim().toUpperCase() && pending.expires > now && !pending.identity && !pending.denied);
    const { op } = body;
    if (op === 'enroll') {
      const { lane, peers } = body;
      if (!matches(LANE, lane) || lane === 'all' || !Array.isArray(peers) || !peers.length || peers.length > 20 ||
          new Set(peers).size !== peers.length || !peers.every((peer) => matches(LANE, peer) && peer !== 'all' && peer !== lane)) {
        return [400, { error: 'invalid_request' }];
      }
      audit.lane = lane;
      if (Object.values(state.identities).some((item) => item.enabled && item.lane === lane)) return [409, { error: 'lane_already_enrolled' }];
      let id;
      do id = `${lane}.${randomBytes(4).toString('hex')}`; while (Object.hasOwn(state.identities, id));
      state.identities[id] = { lane, peers, enabled: true, gen: 1, created: new Date(now).toISOString() };
      try { persist(); } catch (error) {
        delete state.identities[id];
        throw error;
      }
      audit.identity = id;
      return [201, { identity: id, lane, peers, digest: sha256(tokens.laneKey(id)).toString('hex') }];
    }
    if (op === 'pending') {
      return [200, { pending: [...pairings.values()].filter((pending) => pending.expires > now && !pending.identity && !pending.denied)
        .map(({ pairing, origin, uri, created }) => ({ pairing, origin, redirect_uri: uri, age_s: Math.floor((now - created) / 1000) })) }];
    }
    if (op === 'approve' || op === 'deny') {
      const pending = pendingByCode(body.pairing);
      if (!pending) return [404, { error: 'unknown_pairing' }];
      if (op === 'deny') {
        pending.denied = true;
        return [200, {}];
      }
      const identity = own(state.identities, body.identity);
      if (!identity?.enabled) return [404, { error: 'unknown_identity' }];
      Object.assign(audit, { lane: identity.lane, identity: body.identity });
      Object.assign(pending, { identity: body.identity, gen: identity.gen });
      return [200, { identity: body.identity, lane: identity.lane, origin: pending.origin }];
    }
    if (op === 'revoke') {
      const identity = own(state.identities, body.identity);
      if (!identity) return [404, { error: 'unknown_identity' }];
      Object.assign(audit, { lane: identity.lane, identity: body.identity });
      return revoke(body.identity);
    }
    if (op === 'list') {
      const count = (record, id) => Object.values(record).filter((item) => item.identity === id).length;
      return [200, { identities: Object.entries(state.identities).map(([id, { lane, peers, enabled: on, gen }]) => ({
        identity: id, lane, peers, enabled: on, gen, grants: count(state.grants, id), subscriptions: count(state.subscriptions, id),
      })) }];
    }
    return [400, { error: 'unknown_op' }];
  }

  async function verifyCallback(url, webhookSecret, subscription) {
    const challenge = randomBytes(24).toString('base64url');
    const timeout = AbortSignal.timeout(CALLBACK_TIMEOUT);
    try {
      const response = await postWebhook(url, {
        webhookId: `msg_verification_${randomBytes(12).toString('base64url')}`, subscription, allowLoopback,
        body: JSON.stringify({ type: 'verification', challenge }), keys: [webhookKey(webhookSecret)], signal: timeout,
      });
      if (response.status < 200 || response.status >= 300) return statusReason(response.status);
      let echoed;
      try { echoed = JSON.parse(response.body).challenge; } catch { /* challenge_failed below */ }
      const expected = Buffer.from(challenge);
      const actual = Buffer.from(typeof echoed === 'string' ? echoed : '');
      return actual.length === expected.length && timingSafeEqual(actual, expected) ? null : 'challenge_failed';
    } catch (error) {
      return failureReason(error, timeout.aborted);
    }
  }

  // Returns true when a delivery of this message is scheduled or already in flight for this exact row (rid).
  function deliver(subscription, message) {
    const row = own(state.subscriptions, subscription);
    if (!liveRow(row)) return false;
    const { rid, identity: id } = row;
    const flight = `${rid}\n${message.id}`;
    if (inflight.has(flight)) return true;
    inflight.add(flight);
    // The public eventId stays deterministic so receivers dedupe retries and post-restart re-notifications.
    const eventId = tokens.eventId(subscription, message.id);
    const body = JSON.stringify({ eventId, name: EVENT, timestamp: message.ts, data: { id: message.id }, cursor: null });
    let attempt = 0;
    const attemptDelivery = async () => {
      const sub = own(state.subscriptions, subscription);
      const now = Date.now();
      // A re-created row (new rid) never inherits this retry or lends it its keys.
      if (sub?.rid !== rid || !liveRow(sub, now)) return true;
      const { rev } = sub;
      const keys = [sub.secret, ...(sub.previous && sub.previous.until > now ? [sub.previous.secret] : [])]
        .map((sealed) => webhookKey(tokens.open('state', sealed)?.secret)).filter(Boolean);
      if (!keys.length) {
        log({ action: 'event', identity: id, reason: 'no_key', attempt });
        return true;
      }
      attempt++;
      const timeout = AbortSignal.timeout(CALLBACK_TIMEOUT);
      let outcome;
      try {
        const { status } = await postWebhook(sub.url, {
          webhookId: eventId, subscription, body, keys, allowLoopback, signal: AbortSignal.any([timeout, abortFor(id)]),
        });
        outcome = { status };
      } catch (error) {
        outcome = { reason: liveRow(own(state.subscriptions, subscription)) ? failureReason(error, timeout.aborted) : 'revoked' };
      }
      log({ action: 'event', identity: id, ...outcome, attempt });
      const { status } = outcome;
      // Only the row instance and revision this attempt used; a renewal or re-creation in between keeps the row.
      const after = own(state.subscriptions, subscription);
      if (status === 410 && after?.rid === rid && after.rev === rev) {
        delete state.subscriptions[subscription];
        notified.delete(rid);
        persistLater();
      } else if (status === 410 && after?.rid === rid) {
        // Renewed meanwhile: the row stays, and the next tick re-sends this message under the renewed config.
        notified.get(rid)?.delete(message.id);
      }
      return (status >= 200 && status < 300) || status === 410 || status === 413 || attempt >= retryDelays.length;
    };
    const run = async () => {
      let finished = true;
      try { finished = await attemptDelivery(); } catch { log({ action: 'event', identity: id, reason: 'internal', attempt }); }
      if (finished) inflight.delete(flight);
      else setTimeout(run, retryDelays[attempt]).unref();
    };
    setTimeout(run, retryDelays[0]).unref();
    return true;
  }

  let ticking = false;
  async function tick() {
    if (ticking) return;
    ticking = true;
    try {
      // Rows whose family, identity or lifetime has ended are dropped before polling.
      if (dropSubscriptions((sub) => liveRow(sub))) persistLater();
      const byIdentity = new Map();
      for (const [subscription, sub] of Object.entries(state.subscriptions)) {
        if (!byIdentity.has(sub.identity)) byIdentity.set(sub.identity, []);
        byIdentity.get(sub.identity).push(subscription);
      }
      // Rows are re-read after every await, and one identity's failure never ends the pass for the others.
      for (const [id, subscriptions] of byIdentity) {
        try {
          const { gen, lane } = state.identities[id];
          const bus = await busRequest(upstream, 'poll', tokens.laneKey(id), HOST);
          if (!bus.data || !enabled(id, gen)) continue;
          if (bus.data.lane !== lane || !Array.isArray(bus.data.messages)) {
            log({ action: 'event', identity: id, reason: 'lane_mismatch' });
            continue;
          }
          const messages = bus.data.messages.filter((msg) => object(msg) && msg.type !== 'fyi' && matches(MESSAGE_ID, msg.id));
          for (const subscription of subscriptions) {
            const row = own(state.subscriptions, subscription);
            if (!liveRow(row)) continue;
            const seen = notified.get(row.rid) ?? new Set();
            // Seen only once a delivery for this row is actually scheduled or in flight.
            const next = new Set();
            for (const msg of messages) if (seen.has(msg.id) || deliver(subscription, msg)) next.add(msg.id);
            notified.set(row.rid, next);
          }
        } catch {
          log({ action: 'event', identity: id, reason: 'internal' });
        }
      }
    } catch {
      log({ action: 'event', reason: 'internal' });
    } finally {
      ticking = false;
    }
  }

  async function handle(req, res) {
    const [path, query] = req.url.split(/\?(.*)/s, 2);
    const audit = { lane: null, action: 'unknown' };
    let closed = false;
    res.once('close', () => {
      closed = true;
      log({ ...audit, status: res.writableFinished ? res.statusCode : 499 });
    });
    // The client may abort while we await; checked before every dispatch that follows an await.
    const gone = () => res.destroyed || req.socket.destroyed || (closed && !res.writableEnded);
    const respond = (status, data, headers = {}) => {
      if (res.destroyed || res.writableEnded) return;
      const type = typeof data === 'string' ? 'text/html; charset=utf-8' : JSON_TYPE;
      res.writeHead(status, { ...HEADERS, ...(data === undefined ? {} : { 'Content-Type': type }), ...headers });
      res.end(typeof data === 'string' ? data : JSON.stringify(data));
    };
    const fail = (status, error, headers) => respond(status, { error }, headers);
    const method = (allowed) => fail(405, 'method_not_allowed', { Allow: allowed });
    const unauthorized = (invalid) => fail(401, 'unauthorized', { 'WWW-Authenticate':
      `Bearer resource_metadata="${ISSUER}${RESOURCE_METADATA}", scope="${SCOPE}"` + (invalid ? ', error="invalid_token"' : '') });
    const ip = clientIp(req);

    try {
      if (path === '/.well-known/oauth-authorization-server' || path === PROTECTED_METADATA || path === RESOURCE_METADATA) {
        audit.action = 'discovery';
        return req.method === 'GET' ? respond(200, path === '/.well-known/oauth-authorization-server' ? SERVER_METADATA : RESOURCE_DOCUMENT) : method('GET');
      }
      if (path === `${PREFIX}/admin`) {
        // Loopback operators only; anything else looks like an unknown path.
        const token = /^Bearer (\S+)$/.exec(req.headers.authorization ?? '')?.[1];
        if (req.method !== 'POST' || ![HOST, '::1', '::ffff:127.0.0.1'].includes(req.socket.remoteAddress) ||
            FORWARDED.some((name) => req.headers[name] !== undefined) || !token ||
            !timingSafeEqual(sha256(token), adminDigest)) return fail(404, 'not_found');
        let body;
        try { body = JSON.parse(await bodyText(req, 'application/json')); } catch (error) {
          if (error instanceof HttpError) throw error;
          return fail(400, 'invalid_request');
        }
        if (!object(body) || typeof body.op !== 'string' || !/^[a-z]{1,16}$/.test(body.op)) return fail(400, 'invalid_request');
        audit.action = `admin:${body.op}`;
        const [status, data] = adminOp(body, audit);
        return respond(status, data);
      }
      if (path === `${PREFIX}/register`) {
        audit.action = 'register';
        if (req.method !== 'POST') return method('POST');
        let registration;
        const raw = await bodyText(req, 'application/json');
        try { registration = JSON.parse(raw); } catch { return fail(400, 'invalid_client_metadata'); }
        const redirects = registration?.redirect_uris;
        if (!Array.isArray(redirects) || redirects.length < 1 || redirects.length > 5 ||
            new Set(redirects).size !== redirects.length || !redirects.every(allowedRedirect)) return fail(400, 'invalid_redirect_uri');
        const { token_endpoint_auth_method: authMethod = 'none', grant_types: grants = GRANT_TYPES,
          response_types: responses = RESPONSE_TYPES } = registration;
        if (authMethod !== 'none' || !Array.isArray(grants) || !grants.includes('authorization_code') ||
            !Array.isArray(responses) || !responses.includes('code')) return fail(400, 'invalid_client_metadata');
        const clientId = tokens.clientId(redirects);
        if (clientId.length > 4096) return fail(400, 'invalid_redirect_uri');
        return respond(201, { client_id: clientId, redirect_uris: redirects, grant_types: GRANT_TYPES,
          response_types: RESPONSE_TYPES, token_endpoint_auth_method: 'none' });
      }
      if (path === `${PREFIX}/authorize` || path === `${PREFIX}/token`) {
        const authorize = path.endsWith('/authorize');
        audit.action = authorize ? 'authorize' : 'token';
        if (req.method !== 'POST' && !(authorize && req.method === 'GET')) return method(authorize ? 'GET, POST' : 'POST');
        const now = Date.now();
        const retry = retryAfter(ip, audit.action, now);
        if (retry) return fail(429, 'rate_limited', { 'Retry-After': retry });
        if (authorize && req.method === 'POST' && req.headers.origin !== undefined && req.headers.origin !== ISSUER) {
          return fail(403, 'invalid_origin');
        }
        const fields = params(req.method === 'GET' ? query : await bodyText(req, 'application/x-www-form-urlencoded'));
        const page = (pending) => respond(200, pairingPage(pending), {
          'Content-Security-Policy': `default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' ${pending.origin}`,
        });
        const callback = (uri, state, name, value) => {
          const redirect = new URL(uri);
          for (const field of ['code', 'error', 'error_description', 'error_uri', 'state', 'iss']) redirect.searchParams.delete(field);
          redirect.searchParams.set(name, value);
          redirect.searchParams.set('iss', ISSUER);
          if (state !== undefined) redirect.searchParams.set('state', state);
          return respond(303, undefined, { Location: redirect.href });
        };
        if (authorize && req.method === 'POST') {
          const handle = fields.request;
          const pending = typeof handle === 'string' ? pairings.get(handle) : undefined;
          if (!pending || pending.expires <= now) return fail(400, 'invalid_request');
          const { uri, state: clientState } = pending;
          if (pending.denied) {
            pairings.delete(handle);
            return callback(uri, clientState, 'error', 'access_denied');
          }
          if (!pending.identity) return page(pending);
          pairings.delete(handle);
          const identity = enabled(pending.identity, pending.gen);
          if (!identity) return callback(uri, clientState, 'error', 'access_denied');
          Object.assign(audit, { lane: identity.lane, identity: pending.identity });
          return callback(uri, clientState, 'code', tokens.seal('code', {
            identity: pending.identity, gen: pending.gen, uri, client: digest64(pending.clientId), challenge: pending.challenge,
          }, MINUTE));
        }
        const { client_id: clientId, redirect_uri: uri, resource, scope = SCOPE } = fields;
        const redirects = tokens.redirects(clientId);
        if (authorize) {
          if (!redirects?.includes(uri)) return fail(400, 'invalid_request');
          const { state, code_challenge: challenge, code_challenge_method: challengeMethod, response_type: responseType } = fields;
          if (state?.length > 1024) return fail(400, 'invalid_request');
          if (responseType !== 'code') return callback(uri, state, 'error', 'unsupported_response_type');
          if (challengeMethod !== 'S256' || decode(challenge, 43)?.length !== 32) return callback(uri, state, 'error', 'invalid_request');
          if (!validResource(resource)) return callback(uri, state, 'error', 'invalid_target');
          if (scope !== SCOPE && scope !== '') return callback(uri, state, 'error', 'invalid_scope');
          prune(now);
          // Only unanswered requests count; approved or denied ones are bounded by admin actions and never evicted.
          const waiting = [...pairings.values()].filter((pending) => !pending.identity && !pending.denied && pending.expires > now);
          const mine = waiting.filter((pending) => pending.ip === ip);
          if (mine.length >= MAX_PAIRINGS_PER_IP) {
            const oldest = Math.min(...mine.map((pending) => pending.expires));
            return fail(429, 'rate_limited', { 'Retry-After': Math.max(1, Math.ceil((oldest - now) / 1000)) });
          }
          if (waiting.length >= MAX_PAIRINGS) return fail(503, 'temporarily_unavailable');
          const codes = new Set([...pairings.values()].map((pending) => pending.pairing));
          let pairing;
          do {
            const chars = [...randomBytes(8)].map((byte) => PAIRING_ALPHABET[byte & 31]).join('');
            pairing = `${chars.slice(0, 4)}-${chars.slice(4)}`;
          } while (codes.has(pairing));
          const pending = { handle: randomBytes(32).toString('base64url'), pairing, clientId, uri, challenge, state, resource, scope,
            origin: new URL(uri).origin, ip, created: now, expires: now + PAIRING_TTL, identity: null, gen: 0, denied: false };
          pairings.set(pending.handle, pending);
          return page(pending);
        }

        const grantType = fields.grant_type;
        if (grantType !== 'authorization_code' && grantType !== 'refresh_token') return fail(400, 'unsupported_grant_type');
        if (!redirects) return fail(400, 'invalid_client');
        if (!validResource(resource)) return fail(400, 'invalid_target');
        const client = digest64(clientId);
        const issue = (fam, grant) => {
          if (dirty) persist();
          // The envelope lives as long as the family, so a superseded token still opens and trips reuse detection.
          // Idle and absolute deadlines are enforced from the grant row.
          return respond(200, {
            access_token: tokens.seal('access', { sub: grant.identity, gen: grant.gen, fam, client }, ttl * 1000),
            token_type: 'Bearer', expires_in: ttl, scope: SCOPE,
            refresh_token: tokens.seal('refresh', { fam, n: grant.n }, grant.notAfter - Date.now()),
          });
        };
        if (grantType === 'refresh_token') {
          const token = tokens.open('refresh', fields.refresh_token);
          const grant = token && own(state.grants, token.fam);
          const identity = grant && enabled(grant.identity, grant.gen);
          if (!identity || grant.client !== client || now >= grant.idleUntil || now >= grant.notAfter) return fail(400, 'invalid_grant');
          Object.assign(audit, { lane: identity.lane, identity: grant.identity });
          if (token.n === grant.n) {
            const before = { n: grant.n, rotatedAt: grant.rotatedAt, idleUntil: grant.idleUntil };
            Object.assign(grant, { n: grant.n + 1, rotatedAt: now, idleUntil: Math.min(now + idle, grant.notAfter) });
            try { persist(); } catch (error) {
              // Nothing was issued, so the presented token must stay current rather than look like a replay later.
              Object.assign(grant, before);
              throw error;
            }
          } else if (token.n !== grant.n - 1 || now - grant.rotatedAt >= REFRESH_GRACE) {
            // A stale refresh token means two holders; end the whole family and its subscriptions.
            endFamily(token.fam);
            persist();
            return fail(400, 'invalid_grant');
          }
          return issue(token.fam, grant);
        }
        const { code, code_verifier: verifier } = fields;
        const grant = tokens.open('code', code);
        const identity = grant && enabled(grant.identity, grant.gen);
        if (!identity || !redirects.includes(uri) || uri !== grant.uri || client !== grant.client || !matches(VERIFIER, verifier) ||
            !timingSafeEqual(sha256(verifier), Buffer.from(grant.challenge, 'base64url'))) return fail(400, 'invalid_grant');
        Object.assign(audit, { lane: identity.lane, identity: grant.identity });
        const fingerprint = digest64(code);
        if (redeemed.has(fingerprint)) return fail(400, 'invalid_grant');
        if (redeemed.size >= MAX_REDEEMED_CODES) prune(now);
        if (redeemed.size >= MAX_REDEEMED_CODES) return fail(503, 'temporarily_unavailable');
        const fam = randomBytes(16).toString('base64url');
        state.grants[fam] = { identity: grant.identity, gen: grant.gen, client, n: 0, rotatedAt: 0,
          idleUntil: Math.min(now + idle, now + FAMILY_LIFETIME), notAfter: now + FAMILY_LIFETIME };
        try { persist(); } catch (error) {
          // No token was issued, so the code stays redeemable for a retry.
          delete state.grants[fam];
          throw error;
        }
        redeemed.set(fingerprint, grant.exp);
        return issue(fam, state.grants[fam]);
      }
      if (path !== `${PREFIX}/mcp`) return fail(404, 'not_found');
      audit.action = 'mcp';
      if (req.headers.origin !== undefined && req.headers.origin !== ISSUER) return fail(403, 'invalid_origin');
      const bearer = /^Bearer (\S+)$/i.exec(req.headers.authorization ?? '')?.[1];
      const access = tokens.open('access', bearer);
      const identity = access && current(access);
      if (!identity) return unauthorized(req.headers.authorization);
      Object.assign(audit, { lane: identity.lane, identity: access.sub });
      if (req.method !== 'POST') return method('POST');
      const raw = await bodyText(req, 'application/json');
      if (!current(access)) return unauthorized(true);
      const envelope = { jsonrpc: '2.0', id: null };
      const rpcError = (status, code, message, data) => respond(status, { ...envelope, error: { code, message, data } });
      let rpc;
      try { rpc = JSON.parse(raw); } catch { return rpcError(400, -32700, 'Parse error'); }
      const notification = object(rpc) && !Object.hasOwn(rpc, 'id');
      if (!object(rpc) || rpc.jsonrpc !== '2.0' || typeof rpc.method !== 'string' ||
          (!notification && typeof rpc.id !== 'string' && !Number.isSafeInteger(rpc.id))) return rpcError(400, -32600, 'Invalid Request');
      envelope.id = rpc.id ?? null;
      if (rpc.params !== undefined && !object(rpc.params)) return rpcError(400, -32602, 'Invalid params');
      const rpcParams = rpc.params ?? {};
      const version = req.headers['mcp-protocol-version'];
      const modern = rpc.method === 'server/discover' || (version !== undefined && !LEGACY.includes(version)) ||
        Object.hasOwn(rpcParams._meta ?? {}, MCP_META + 'protocolVersion');
      if (modern) {
        if (version === undefined || version !== rpcParams._meta?.[MCP_META + 'protocolVersion'] ||
            req.headers['mcp-method'] !== rpc.method ||
            (rpc.method === 'tools/call' && (req.headers['mcp-name'] === undefined || mcpName(req.headers['mcp-name']) !== rpcParams.name))) {
          return rpcError(400, -32020, 'Header mismatch');
        }
        if (version !== MODERN) return rpcError(400, -32022, 'Unsupported protocol version', { supported: VERSIONS, requested: version });
        if (!object(rpcParams._meta[MCP_META + 'clientCapabilities'])) return rpcError(400, -32602, 'Invalid params');
      }
      const clientError = modern ? 400 : 200;
      const result = (data) => respond(200, { ...envelope, result: modern ? {
        resultType: 'complete', ...data, _meta: { [MCP_META + 'serverInfo']: SERVER_INFO },
      } : data });
      if (notification) {
        if (!modern && rpc.method === 'notifications/initialized') {
          audit.action = 'initialized';
          return respond(202);
        }
        return rpcError(400, -32600, 'Unsupported notification');
      }
      if (!modern && rpc.method === 'initialize') {
        audit.action = 'initialize';
        if (typeof rpcParams.protocolVersion !== 'string' || !object(rpcParams.capabilities) ||
            typeof rpcParams.clientInfo?.name !== 'string' || typeof rpcParams.clientInfo?.version !== 'string') {
          return rpcError(400, -32602, 'Invalid params');
        }
        const protocolVersion = LEGACY.includes(rpcParams.protocolVersion) ? rpcParams.protocolVersion : LEGACY[0];
        return result({ protocolVersion, capabilities: CAPABILITIES, serverInfo: SERVER_INFO });
      }
      if (rpc.method === 'server/discover') {
        audit.action = 'discover';
        return result({ supportedVersions: VERSIONS, capabilities: CAPABILITIES });
      }
      if (!modern && rpc.method === 'ping') {
        audit.action = 'ping';
        return result({});
      }
      if (rpc.method === 'tools/list') {
        audit.action = 'tools/list';
        return result({ tools: TOOLS });
      }
      if (rpc.method === 'events/list') {
        audit.action = 'events/list';
        return result({ events: EVENTS });
      }
      if (rpc.method === 'events/subscribe' || rpc.method === 'events/unsubscribe') {
        audit.action = rpc.method;
        const { name, arguments: eventArgs, delivery, ttlMs } = rpcParams;
        // The audit names the refused field or failure reason, never a value.
        const invalid = (field, data) => {
          audit.reason = field;
          return rpcError(clientError, -32602, 'Invalid params', data);
        };
        if (name !== EVENT) return invalid('name', { kind: 'event' });
        if (eventArgs != null && !(object(eventArgs) && !Object.keys(eventArgs).length)) return invalid('arguments');
        if (!object(delivery) || delivery.mode !== 'webhook') return invalid('delivery');
        if (typeof delivery.url !== 'string' || delivery.url.length > MAX_CALLBACK_URL) return invalid('url');
        // The principal is the grant family: another approval or connector of this identity gets its own row.
        const subscription = tokens.subscriptionId(access.fam, delivery.url);
        if (rpc.method === 'events/unsubscribe') {
          const row = own(state.subscriptions, subscription);
          if (row) {
            delete state.subscriptions[subscription];
            notified.delete(row.rid);
          }
          if (row || dirty) persist();
          return result({});
        }
        if (!callbackUrl(delivery.url, allowLoopback)) return invalid('url');
        if (!webhookKey(delivery.secret)) return invalid('secret');
        if (!(ttlMs === undefined || ttlMs === null || (Number.isSafeInteger(ttlMs) && ttlMs >= 0))) return invalid('ttlMs');
        // Every other live row of this identity counts, with one predicate at one timestamp; ended families free their slot.
        const full = () => {
          const now = Date.now();
          return Object.entries(state.subscriptions).filter(([id, sub]) =>
            id !== subscription && sub.identity === access.sub && liveRow(sub, now)).length >= MAX_SUBSCRIPTIONS;
        };
        const exhausted = (limit = 'subscriptions', max = MAX_SUBSCRIPTIONS) => {
          audit.reason = `limit_${limit}`;
          return rpcError(clientError, -32025, 'Resource exhausted', { limit, max });
        };
        if (full()) return exhausted();
        const cacheKey = verifiedKey(access.fam, delivery.url);
        // Expired entries go first; then at most 10 per family and 1024 overall.
        const verificationCap = () => {
          pruneVerified(Date.now());
          if (verifiedOf(access.fam).length >= MAX_VERIFIED_PER_FAMILY) return MAX_VERIFIED_PER_FAMILY;
          return Object.keys(state.verified).length >= MAX_VERIFIED ? MAX_VERIFIED : 0;
        };
        if (!(own(state.verified, cacheKey) > Date.now())) {
          let cap = verificationCap();
          if (cap) return exhausted('verifications', cap);
          const reason = await verifyCallback(delivery.url, delivery.secret, subscription);
          if (reason) {
            audit.reason = reason;
            return rpcError(clientError, -32015, 'Callback endpoint error', { reason });
          }
          if (!current(access)) return unauthorized(true);
          cap = verificationCap();
          if (cap) return exhausted('verifications', cap);
          state.verified[cacheKey] = Date.now() + DAY;
        }
        if (gone()) return;
        if (!current(access)) return unauthorized(true);
        if (full()) return exhausted();
        const now = Date.now();
        // Never outlives the sign-in that owns it; refreshBefore is exactly the stored expiry.
        const family = state.grants[access.fam];
        const expires = Math.min(family.idleUntil, family.notAfter,
          now + (ttlMs === undefined ? DAY : ttlMs === null ? 7 * DAY : Math.min(7 * DAY, Math.max(HOUR, ttlMs))));
        // Sealed for the subscription lifetime plus the rotation overlap, resealed on every subscribe or renew.
        const seal = (secret) => tokens.seal('state', { secret }, expires - now + SECRET_OVERLAP);
        const prior = own(state.subscriptions, subscription);
        const existing = liveRow(prior, now) ? prior : null;
        const before = existing && { ...existing };
        if (!existing) {
          state.subscriptions[subscription] = { identity: access.sub, gen: access.gen, fam: access.fam,
            rid: randomBytes(16).toString('base64url'), rev: 1, url: delivery.url, name: EVENT,
            secret: seal(delivery.secret), previous: null, expires };
        } else {
          const old = tokens.open('state', existing.secret)?.secret;
          if (old !== delivery.secret) {
            existing.previous = old ? { secret: tokens.seal('state', { secret: old }, SECRET_OVERLAP), until: now + SECRET_OVERLAP } : null;
          }
          Object.assign(existing, { secret: seal(delivery.secret), expires, rev: existing.rev + 1 });
        }
        try { persist(); } catch (error) {
          // Not accepted, so not delivered to either.
          if (existing) Object.assign(existing, before);
          else if (prior) state.subscriptions[subscription] = prior;
          else delete state.subscriptions[subscription];
          throw error;
        }
        return result({ id: subscription, refreshBefore: new Date(expires).toISOString(), cursor: null, truncated: false });
      }
      if (rpc.method !== 'tools/call') return rpcError(modern ? 404 : 200, -32601, 'Method not found');
      const tool = TOOL_MAP.get(rpcParams.name);
      if (!tool) return rpcError(clientError, -32602, 'Unknown tool');
      audit.action = tool.name;
      const args = rpcParams.arguments === undefined ? {} : rpcParams.arguments;
      if (!validArgs(tool.inputSchema, args)) return result(toolResult({ error: 'invalid_arguments' }, true));
      if (tool.name === 'send' && !identity.peers.includes(args.to)) {
        return result(toolResult({ status: 403, error: 'recipient not allowed for this lane' }, true));
      }
      if (Buffer.byteLength(busBody(tool.name, args) ?? '') > MAX_BUS_REQUEST) {
        return result(toolResult({ status: 413, error: 'body too large' }, true));
      }
      const key = tokens.laneKey(access.sub);
      const tokenHash = digest64(bearer);
      // A key rejected by the bus (keys.json rotated) ends this token, so the client signs in again.
      const busRejected = () => {
        verifiedTokens.delete(tokenHash);
        return unauthorized(true);
      };
      if (!verifiedTokens.has(tokenHash)) {
        const check = await busRequest(upstream, 'whoami', key, ip);
        if (check.status === 401) return busRejected();
        if (!check.data) return result(toolResult(check, true));
        if (check.data.lane !== identity.lane) return result(toolResult({ status: 403, error: 'lane_not_allowed' }, true));
        if (verifiedTokens.size < MAX_VERIFIED_TOKENS && enabled(access.sub, access.gen)) {
          verifiedTokens.set(tokenHash, { identity: access.sub, until: access.exp });
        }
      }
      if (gone()) return;
      // Revocation or family loss during the awaits above must stop the dispatch.
      if (!current(access)) return unauthorized(true);
      if (tool.name === 'whoami') return result(toolResult({ lane: identity.lane, identity: access.sub, peers: identity.peers }));
      if (tool.name === 'ack') {
        // The receipt goes to the sender, so it follows the same peer lock as send. FYI acks only close.
        const read = await busRequest(upstream, 'read', key, ip, { id: args.id });
        if (read.status === 401) return busRejected();
        if (!read.data) return result(toolResult(read, true));
        const message = read.data.message;
        if (message?.type !== 'fyi' && !identity.peers.includes(message?.from)) {
          return result(toolResult({ status: 403, error: 'recipient not allowed for this lane' }, true));
        }
        if (gone()) return;
        if (!current(access)) return unauthorized(true);
      }
      const bus = await busRequest(upstream, tool.name, key, ip, args);
      if (bus.status === 401) return busRejected();
      return result(bus.data ? toolResult(bus.data) : toolResult(bus, true));
    } catch (error) {
      if (error instanceof HttpError) return fail(error.status, error.message, error.status === 413 ? { Connection: 'close' } : {});
      return fail(500, 'internal');
    }
  }

  const server = http.createServer({ headersTimeout: 10_000, requestTimeout: 15_000, connectionsCheckingInterval: 1000 }, handle);
  server.maxHeadersCount = 50;
  server.on('clientError', (error, socket) => {
    if (error.code === 'ECONNRESET' || !socket.writable) return socket.destroy();
    const status = error.code === 'ERR_HTTP_REQUEST_TIMEOUT' ? 408 : error.code === 'HPE_HEADER_OVERFLOW' ? 431 : 400;
    log({ lane: null, action: 'http', status });
    socket.end(`HTTP/1.1 ${status} ${http.STATUS_CODES[status]}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  });
  await new Promise((resolve, reject) => server.once('error', reject).listen(port, HOST, resolve));
  setInterval(() => {
    try {
      const now = Date.now();
      prune(now);
      pruneState(now);
    } catch {
      log({ action: 'state', reason: 'prune_failed' });
    }
  }, MINUTE).unref();
  setInterval(tick, eventPoll).unref();
  console.log(`fleet-mcp listening on ${HOST}:${server.address().port}`);
}

async function adminCli([op, ...rest]) {
  const flags = { '--lane': 'lane', '--peers': 'peers', '--pairing': 'pairing', '--identity': 'identity' };
  if (!op) throw new Error('usage: mcp-gateway.mjs admin <enroll|pending|approve|deny|revoke|list> [--lane L] [--peers a,b] [--pairing CODE] [--identity ID]');
  const body = { op };
  for (let i = 0; i < rest.length; i += 2) {
    const name = flags[rest[i]];
    if (!name || rest[i + 1] === undefined) throw new Error(`invalid option ${rest[i]}`);
    body[name] = name === 'peers' ? rest[i + 1].split(',').map((lane) => lane.trim()).filter(Boolean) : rest[i + 1];
  }
  let secret;
  try { secret = readFileSync(process.env.FLEET_MCP_SECRET_FILE || '/etc/fleet-mcp/token-secret'); }
  catch { throw new Error('cannot read token-secret (run as root or set FLEET_MCP_SECRET_FILE)'); }
  const port = setting('FLEET_MCP_PORT', 14631, 65535);
  const response = await fetch(`http://${HOST}:${port}${PREFIX}/admin`, {
    method: 'POST', body: JSON.stringify(body), signal: AbortSignal.timeout(10_000),
    headers: { Authorization: `Bearer ${adminToken(secret)}`, 'Content-Type': 'application/json' },
  });
  const text = await response.text();
  if (!response.ok) throw new Error(`admin ${op} failed: HTTP ${response.status} ${text}`);
  console.log(JSON.stringify(JSON.parse(text), null, 2));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    if (process.argv[2] === 'admin') await adminCli(process.argv.slice(3));
    else await serve();
  } catch (error) {
    console.error(`fleet-mcp: ${error.message}`);
    process.exitCode = 1;
  }
}
