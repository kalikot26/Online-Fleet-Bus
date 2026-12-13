import http from 'node:http';
import {
  createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, randomBytes, timingSafeEqual,
} from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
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
const SERVER_INFO = { name: 'fleet-mcp', version: '1.0.0' };
const CAPABILITIES = { tools: {} };
const MINUTE = 60_000;
const MAX_BODY = 32_768;
const MAX_BUS_BODY = 9 * 1024 * 1024;
const MAX_IPS = 4096;
const MAX_REDEEMED_CODES = 4096;
const AUTH_LIMIT = 10;
const LANE = /^[a-z0-9][a-z0-9-]{0,39}$/;
const LANE_KEY = /^[\x21-\x7e]{1,200}$/;
const BASE64URL = /^[A-Za-z0-9_-]+$/;
const VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;
const HEADERS = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'origin' };
const JSON_TYPE = 'application/json; charset=utf-8';
const GRANT_TYPES = ['authorization_code'];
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

const idSchema = { type: 'string', pattern: '^\\d{15}-[a-f0-9]{8}$' };
const bodySchema = { type: 'string', maxLength: 8000 };
const refSchema = { type: 'string', maxLength: 300 };
const schema = (properties = {}, required = []) => ({ type: 'object', properties, required, additionalProperties: false });
const TOOLS = [
  { name: 'whoami', description: 'Show the Fleet Bus identity for this connector.', inputSchema: schema() },
  { name: 'lanes', description: 'List the Fleet Bus lanes visible to this lane.', inputSchema: schema() },
  { name: 'poll', description: 'List pending messages for this lane.', inputSchema: schema() },
  { name: 'read', description: 'Read an accessible pending message by ID.', inputSchema: schema({ id: idSchema }, ['id']) },
  { name: 'send', description: 'Send a message to a Fleet Bus lane or to all other lanes.', inputSchema: schema({
    to: { type: 'string', pattern: LANE.source },
    topic: { type: 'string', enum: ['deployment', 'staging-deploy', 'migrations', 'fixes', 'work'] },
    subject: { type: 'string', minLength: 1, maxLength: 200 },
    type: { type: 'string', enum: ['task', 'correction', 'report', 'ack', 'gate', 'blocked', 'note', 'fyi'], default: 'task' },
    body: bodySchema,
    reply_to: idSchema,
    branch: refSchema,
    pr: refSchema,
    paths: { type: 'array', items: refSchema, maxItems: 20 },
    authorized: { type: 'boolean', default: false, description: 'Owner authorization for the message. FYI cannot be authorized.' },
  }, ['to', 'topic', 'subject', 'body']) },
  { name: 'ack', description: 'Acknowledge a pending message and close it. The receipt body is optional.',
    inputSchema: schema({ id: idSchema, body: bodySchema }, ['id']) },
  { name: 'done', description: 'Close a pending message without sending a receipt.', inputSchema: schema({ id: idSchema }, ['id']) },
];
const TOOL_MAP = new Map(TOOLS.map((tool) => [tool.name, tool]));

const object = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const matches = (pattern, value) => typeof value === 'string' && pattern.test(value);
const sha256 = (value) => createHash('sha256').update(value).digest();
const escapeHtml = (value) => value.replace(/[&<>"']/g, (char) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
})[char]);

class HttpError extends Error {
  constructor(status, error) {
    super(error);
    this.status = status;
  }
}

function setting(name, fallback, max) {
  const value = Number(process.env[name] ?? fallback);
  if (!Number.isSafeInteger(value) || value < 1 || value > max) throw new Error(`invalid ${name}`);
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

function credentials(secret) {
  const derive = (purpose, salt = Buffer.alloc(0)) => hkdfSync('sha256', secret, salt, `fleet-mcp/v1/${purpose}`, 32);
  // A restart clears redemption tracking, so codes from the previous process must also expire.
  const keys = { client: derive('client'), code: derive('code', randomBytes(32)), access: derive('access') };
  const sign = (value) => createHmac('sha256', keys.client).update(value).digest();
  return {
    clientId(redirects) {
      const data = Buffer.from(JSON.stringify(redirects)).toString('base64url');
      return `${data}.${sign(data).toString('base64url')}`;
    },
    redirects(id) {
      if (typeof id !== 'string' || id.length > 4096) return null;
      const [data, signature, extra] = id.split('.');
      const tag = decode(signature, 43);
      const bytes = decode(data, 4052);
      if (extra !== undefined || tag?.length !== 32 || !bytes || !timingSafeEqual(tag, sign(data))) return null;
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
  };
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

function authorizationPage(fields, redirect) {
  const hidden = Object.entries(fields).map(([name, value]) =>
    `<input type="hidden" name="${escapeHtml(name)}" value="${escapeHtml(value)}">`).join('\n');
  return `<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Fleet Bus sign-in</title>
<main><h1>Fleet Bus sign-in</h1>
<p>Allow ${escapeHtml(redirect.origin)} to use your Fleet Bus lane.</p>
<form method="post" action="${PREFIX}/authorize" autocomplete="off">
${hidden}
<label>Lane key <input name="lane_key" type="password" maxlength="200" required></label>
<button type="submit">Allow access</button>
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

async function busRequest(upstream, action, key, ip, args = {}) {
  let endpoint = `/fleet-bus/v1/${action}`;
  const headers = { Authorization: `Bearer ${key}`, 'X-Real-IP': ip };
  let body;
  if (action === 'read') endpoint += `?${new URLSearchParams({ id: args.id })}`;
  if (action === 'send') {
    const { branch, pr, paths, ...fields } = args;
    body = { ...fields, refs: { branch, pr, paths } };
  } else if (action === 'ack' || action === 'done') body = args;
  if (body) headers['Content-Type'] = 'application/json';
  const signal = AbortSignal.timeout(7500);
  try {
    const response = await fetch(upstream + endpoint, {
      headers, method: body ? 'POST' : 'GET', body: body && JSON.stringify(body),
      redirect: 'manual', signal,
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

export async function serve(secret = loadSecret(), port = setting('FLEET_MCP_PORT', 14631, 65535)) {
  if (secret.length < 32) throw new Error('token-secret credential must contain at least 32 bytes');
  const upstream = busOrigin();
  const ttl = setting('FLEET_MCP_ACCESS_TTL_S', 3600, 86_400);
  const lanes = new Set((process.env.FLEET_MCP_LANES ?? 'joric-duet').split(',').map((lane) => lane.trim()));
  if (![...lanes].every((lane) => LANE.test(lane))) throw new Error('invalid FLEET_MCP_LANES');
  const tokens = credentials(secret);
  const redeemed = new Map();
  const limits = new Map();

  function prune(now) {
    for (const [code, expires] of redeemed) if (expires <= now) redeemed.delete(code);
    for (const [ip, window] of limits) if (window.until <= now) limits.delete(ip);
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

  async function handle(req, res) {
    const [path, query] = req.url.split(/\?(.*)/s, 2);
    const audit = { lane: null, action: 'unknown' };
    res.once('close', () => console.log(JSON.stringify({ ts: new Date().toISOString(), ...audit,
      status: res.writableFinished ? res.statusCode : 499 })));
    const respond = (status, data, headers = {}) => {
      if (res.destroyed || res.writableEnded) return;
      const type = typeof data === 'string' ? 'text/html; charset=utf-8' : JSON_TYPE;
      res.writeHead(status, { ...HEADERS, ...(data === undefined ? {} : { 'Content-Type': type }), ...headers });
      res.end(typeof data === 'string' ? data : JSON.stringify(data));
    };
    const fail = (status, error, headers) => respond(status, { error }, headers);
    const method = (allowed) => fail(405, 'method_not_allowed', { Allow: allowed });
    const ip = clientIp(req);

    try {
      if (path === '/.well-known/oauth-authorization-server' || path === PROTECTED_METADATA || path === RESOURCE_METADATA) {
        audit.action = 'discovery';
        return req.method === 'GET' ? respond(200, path === '/.well-known/oauth-authorization-server' ? SERVER_METADATA : RESOURCE_DOCUMENT) : method('GET');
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
        const retry = retryAfter(ip, audit.action, Date.now());
        if (retry) return fail(429, 'rate_limited', { 'Retry-After': retry });
        if (authorize && req.method === 'POST' && req.headers.origin !== undefined && req.headers.origin !== ISSUER) {
          return fail(403, 'invalid_origin');
        }
        const fields = params(req.method === 'GET' ? query : await bodyText(req, 'application/x-www-form-urlencoded'));
        const { client_id: clientId, redirect_uri: uri, resource, scope = SCOPE } = fields;
        const redirects = tokens.redirects(clientId);
        if (authorize) {
          if (!redirects?.includes(uri)) return fail(400, 'invalid_request');
          const { state, code_challenge: challenge, code_challenge_method: challengeMethod, response_type: responseType } = fields;
          const redirect = new URL(uri);
          const callback = (name, value) => {
            for (const field of ['code', 'error', 'error_description', 'error_uri', 'state', 'iss']) redirect.searchParams.delete(field);
            redirect.searchParams.set(name, value);
            redirect.searchParams.set('iss', ISSUER);
            if (state !== undefined) redirect.searchParams.set('state', state);
            return respond(303, undefined, { Location: redirect.href });
          };
          if (state?.length > 1024) return fail(400, 'invalid_request');
          if (responseType !== 'code') return callback('error', 'unsupported_response_type');
          if (challengeMethod !== 'S256' || decode(challenge, 43)?.length !== 32) return callback('error', 'invalid_request');
          if (!validResource(resource)) return callback('error', 'invalid_target');
          if (scope !== SCOPE && scope !== '') return callback('error', 'invalid_scope');
          if (req.method === 'GET') {
            const hidden = { client_id: clientId, redirect_uri: uri, response_type: responseType,
              code_challenge: challenge, code_challenge_method: challengeMethod, scope };
            if (state !== undefined) hidden.state = state;
            if (resource !== undefined) hidden.resource = resource;
            return respond(200, authorizationPage(hidden, redirect), {
              'Content-Security-Policy': `default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' ${redirect.origin}`,
            });
          }
          const key = fields.lane_key?.trim();
          if (!matches(LANE_KEY, key)) return fail(401, 'access_denied');
          const bus = await busRequest(upstream, 'whoami', key, ip);
          if (bus.status === 401 || bus.status === 403) return fail(401, 'access_denied');
          if (bus.status) return fail(bus.status === 429 ? 429 : 503, 'temporarily_unavailable');
          const lane = bus.data.lane;
          if (!matches(LANE, lane)) return fail(503, 'temporarily_unavailable');
          audit.lane = lane;
          if (!lanes.has(lane)) return callback('error', 'access_denied');
          return callback('code', tokens.seal('code', { key, lane, uri, client: sha256(clientId).toString('base64url'), challenge }, MINUTE));
        }

        if (fields.grant_type !== 'authorization_code') return fail(400, 'unsupported_grant_type');
        if (!redirects) return fail(400, 'invalid_client');
        if (!validResource(resource)) return fail(400, 'invalid_target');
        const { code, code_verifier: verifier } = fields;
        const grant = tokens.open('code', code);
        if (!grant || !lanes.has(grant.lane) || !redirects.includes(uri) || uri !== grant.uri ||
            sha256(clientId).toString('base64url') !== grant.client || !matches(VERIFIER, verifier) ||
            !timingSafeEqual(sha256(verifier), Buffer.from(grant.challenge, 'base64url'))) return fail(400, 'invalid_grant');
        audit.lane = grant.lane;
        const fingerprint = sha256(code).toString('base64url');
        if (redeemed.has(fingerprint)) return fail(400, 'invalid_grant');
        if (redeemed.size >= MAX_REDEEMED_CODES) prune(Date.now());
        if (redeemed.size >= MAX_REDEEMED_CODES) return fail(503, 'temporarily_unavailable');
        const accessToken = tokens.seal('access', { key: grant.key, lane: grant.lane }, ttl * 1000);
        redeemed.set(fingerprint, grant.exp);
        return respond(200, { access_token: accessToken, token_type: 'Bearer', expires_in: ttl, scope: SCOPE });
      }
      if (path !== `${PREFIX}/mcp`) return fail(404, 'not_found');
      audit.action = 'mcp';
      if (req.headers.origin !== undefined && req.headers.origin !== ISSUER) return fail(403, 'invalid_origin');
      const bearer = /^Bearer (\S+)$/i.exec(req.headers.authorization ?? '')?.[1];
      const access = tokens.open('access', bearer);
      if (!access || !lanes.has(access.lane)) {
        const challenge = `Bearer resource_metadata="${ISSUER}${RESOURCE_METADATA}", scope="${SCOPE}"`;
        return fail(401, 'unauthorized', { 'WWW-Authenticate': challenge + (req.headers.authorization ? ', error="invalid_token"' : '') });
      }
      audit.lane = access.lane;
      if (req.method !== 'POST') return method('POST');
      const raw = await bodyText(req, 'application/json');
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
      if (rpc.method !== 'tools/call') return rpcError(modern ? 404 : 200, -32601, 'Method not found');
      const tool = TOOL_MAP.get(rpcParams.name);
      if (!tool) return rpcError(modern ? 400 : 200, -32602, 'Unknown tool');
      audit.action = tool.name;
      const args = rpcParams.arguments === undefined ? {} : rpcParams.arguments;
      if (!validArgs(tool.inputSchema, args)) return result(toolResult({ error: 'invalid_arguments' }, true));
      const identity = await busRequest(upstream, 'whoami', access.key, ip);
      if (!identity.data) return result(toolResult(identity, true));
      if (identity.data.lane !== access.lane || !lanes.has(identity.data.lane)) {
        return result(toolResult({ status: 403, error: 'lane_not_allowed' }, true));
      }
      if (res.destroyed) return;
      const bus = tool.name === 'whoami' ? identity : await busRequest(upstream, tool.name, access.key, ip, args);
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
    console.log(JSON.stringify({ ts: new Date().toISOString(), lane: null, action: 'http', status }));
    socket.end(`HTTP/1.1 ${status} ${http.STATUS_CODES[status]}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  });
  await new Promise((resolve, reject) => server.once('error', reject).listen(port, HOST, resolve));
  setInterval(() => prune(Date.now()), MINUTE).unref();
  console.log(`fleet-mcp listening on ${HOST}:${server.address().port}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try { await serve(); }
  catch (error) {
    console.error(`fleet-mcp: ${error.message}`);
    process.exitCode = 1;
  }
}
