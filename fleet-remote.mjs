import { readFileSync, existsSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { parseArgs } from 'node:util';

const HELP = `Usage: node fleet-remote.mjs <command> [--config <path>] [--profile <name>]

  whoami | health | lanes
  send --to <lane|all> --topic <topic> --subject <text> [--type <type>] [--authorized]
       [--reply-to <id>] [--branch <name>] [--pr <value>] [--paths <a,b>] [--from <lane>]
       [--body <text> | --body-file <path> | stdin]
  poll [--json]
  read --id <id> | done --id <id> | ack --id <id> [--body <text>]
  wait [--timeout <seconds>]  (0 waits forever)
  help

Topics: deployment, staging-deploy, migrations, fixes, work`;

const stringOptions = ['config', 'profile', 'to', 'topic', 'subject', 'type', 'reply-to', 'branch', 'pr',
  'paths', 'from', 'body', 'body-file', 'id', 'timeout'];
let key;

function redact(value) {
  return typeof key === 'string' && key ? String(value).replaceAll(key, 'fbk_***') : String(value);
}

function print(value) {
  console.log(redact(value));
}

function visible(value) {
  return value.replace(/[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069]/g,
    (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

function printError(error) {
  console.error(visible(redact(error.message).replace(/fbk_[A-Za-z0-9_-]+/g, 'fbk_***')));
}

function insideGit(path) {
  for (let dir = dirname(path); ; dir = dirname(dir)) {
    if (existsSync(join(dir, '.git'))) return true;
    if (dir === dirname(dir)) return false;
  }
}

function loadConfig(options) {
  let url = process.env.FLEET_REMOTE_URL;
  let suffix = '';
  if (url && process.env.FLEET_REMOTE_KEY) {
    key = process.env.FLEET_REMOTE_KEY;
  } else {
    const selectedProfile = options.profile ?? process.env.FLEET_REMOTE_PROFILE;
    const profile = selectedProfile ?? 'default';
    if (!/^[a-z0-9][a-z0-9._-]*$/i.test(profile)) throw new Error('fleet-remote: invalid profile name');
    if (options.config !== undefined) {
      const escape = process.platform === 'win32' ? "''" : "'\"'\"'";
      suffix = ` --config '${options.config.replaceAll("'", escape)}'`;
    }
    if (selectedProfile !== undefined) suffix += ` --profile ${profile}`;
    const file = resolve(options.config ?? process.env.FLEET_REMOTE_CONFIG ?? join(homedir(), '.fleet-remote', `${profile}.json`));
    let config;
    try {
      config = JSON.parse(readFileSync(file, 'utf8'));
      if (insideGit(file)) console.error('fleet-remote: config file is inside a git work tree');
      if (process.platform !== 'win32' && (statSync(file).mode & 0o077)) {
        console.error('fleet-remote: config file permits group or other access');
      }
    } catch {
      throw new Error('fleet-remote: cannot read or parse config file');
    }
    url = config?.url;
    key = config?.key;
    const keys = config?.keys;
    if (typeof key !== 'string' && keys && typeof keys === 'object' && !Array.isArray(keys)) {
      if (!Object.hasOwn(keys, profile) || typeof keys[profile] !== 'string') {
        throw new Error(`fleet-remote: no key for profile "${profile}" in config file`);
      }
      key = keys[profile];
    }
  }
  if (typeof key !== 'string' || !key.length || typeof url !== 'string') {
    throw new Error('fleet-remote: config requires a URL and key');
  }
  let parsed;
  try { parsed = new URL(url); } catch { throw new Error('fleet-remote: invalid URL'); }
  const local = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
  if ((parsed.protocol !== 'https:' && !(local && parsed.protocol === 'http:')) ||
      parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error('fleet-remote: use an HTTPS URL without credentials, query or fragment (local HTTP is allowed)');
  }
  return { base: parsed.href.replace(/\/+$/, ''), host: parsed.host, suffix };
}

class HttpError extends Error {
  constructor(response, error) {
    super(`fleet-remote: ${response.status} ${typeof error === 'string' ? error : response.statusText || 'HTTP error'}`);
    this.status = response.status;
    const retry = response.headers.get('retry-after');
    this.retryMs = /^\d+$/.test(retry ?? '') ? Number(retry) * 1000 : Date.parse(retry) - Date.now();
  }
}

async function request(base, path, body, timeout = 20_000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  try {
    const headers = path === '/health' ? {} : { Authorization: `Bearer ${key}` };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const response = await fetch(base + path, {
      method: body === undefined ? 'GET' : 'POST',
      body: body === undefined ? undefined : JSON.stringify(body),
      headers, redirect: 'manual', signal: controller.signal,
    });
    if (response.ok) return await response.json();
    const data = await response.json().catch(() => null);
    throw new HttpError(response, data?.error);
  } finally {
    clearTimeout(timer);
  }
}

function printPoll(lane, messages, suffix) {
  print(`FLEET-REMOTE: ${messages.length} pending for ${lane}`);
  for (const msg of messages) {
    const auth = msg.authorized ? 'AUTHORIZED' : 'orient/read-only';
    print(`\n  [${msg.type}] ${visible(msg.subject)}\n` +
      `    id=${msg.id}  from=${msg.from}  topic=${msg.topic}  ${auth}  ${msg.ts}\n` +
      (msg.refs?.branch ? `    branch=${visible(msg.refs.branch)}\n` : '') +
      (msg.reply_to ? `    reply_to=${msg.reply_to}\n` : '') +
      ['read', 'ack', 'done'].map((command) => `    ${command}:  node fleet-remote.mjs ${command} --id ${msg.id}${suffix}`).join('\n'));
  }
}

async function wait({ base, host, suffix }, options) {
  const timeout = (options.timeout ?? '0').trim();
  const duration = Number(timeout);
  if (!timeout || !Number.isFinite(duration) || duration < 0) {
    throw new Error('fleet-remote: --timeout must be a non-negative number');
  }
  const deadline = duration === 0 ? Infinity : performance.now() + duration * 1000;
  const remaining = () => deadline - performance.now();
  let lane;
  let delay = 2000;
  while (remaining() > 0) {
    try {
      if (!lane) {
        ({ lane } = await request(base, '/v1/whoami', undefined, Math.min(20_000, remaining())));
        print(`FLEET-REMOTE: listening on ${lane} via ${host}…`);
        delay = 2000;
      }
      if (remaining() <= 0) break;
      const { messages } = await request(base, '/v1/wait?timeout=50', undefined, Math.min(70_000, remaining()));
      delay = 2000;
      if (!messages.length) continue;
      print(`FLEET-REMOTE WAKE — lane ${lane}\n`);
      printPoll(lane, messages, suffix);
      print(`\nHandle each per protocol: read -> ack (fyi: done) -> act only if authorized & in-mandate -> send a report (--reply-to <id>) when finished, then RE-ARM: node fleet-remote.mjs wait${suffix}`);
      return;
    } catch (error) {
      if (error instanceof HttpError) {
        if (error.status === 409 && lane) {
          print(`FLEET-REMOTE: lane ${lane} already listening — not starting a second waiter.`);
          return;
        }
        if (error.status === 401 || error.status === 403) {
          printError(error);
          process.exitCode = 1;
          return;
        }
        if (error.status !== 429 && error.status < 500) throw error;
      }
      const retry = Number.isFinite(error.retryMs) ? error.retryMs : 0;
      const pause = Math.min(remaining(), Math.max(delay, retry));
      if (pause > 0) await sleep(Math.min(pause, 2_147_483_647));
      delay = Math.min(60_000, delay * 2);
    }
  }
  print(`FLEET-REMOTE: quiet${lane ? ` on ${lane}` : ''} after ${duration}s.`);
}

async function main() {
  let parsed;
  try {
    parsed = parseArgs({
      allowPositionals: true,
      options: {
        ...Object.fromEntries(stringOptions.map((name) => [name, { type: 'string' }])),
        authorized: { type: 'boolean' }, json: { type: 'boolean' }, help: { type: 'boolean', short: 'h' },
      },
    });
  } catch {
    throw new Error('fleet-remote: invalid arguments (see help)');
  }
  const { values: options, positionals: [command, ...extra] } = parsed;
  if (options.help || command === 'help' || !command) return print(HELP);
  if (extra.length || !['whoami', 'health', 'lanes', 'send', 'poll', 'read', 'done', 'ack', 'wait'].includes(command)) {
    throw new Error('fleet-remote: unknown command or arguments (see help)');
  }
  const config = loadConfig(options);
  const call = (endpoint, body) => request(config.base, `/v1/${endpoint}`, body);
  switch (command) {
    case 'health': return print(JSON.stringify(await request(config.base, '/health')));
    case 'whoami': return print((await call('whoami')).lane);
    case 'lanes': {
      for (const lane of (await call('lanes')).lanes) {
        print(`${lane.lane}\t${lane.online ? 'ONLINE' : 'OFFLINE'}\tlast seen ${lane.last_seen ?? 'never'}\t${lane.pending} pending`);
      }
      return;
    }
    case 'send': {
      const { to, topic, subject, type = 'task', authorized, from, branch, pr } = options;
      if (!to || !topic || !subject) throw new Error('fleet-remote: send needs --to, --topic and --subject');
      if (options.body !== undefined && options['body-file'] !== undefined) {
        throw new Error('fleet-remote: use only one of --body and --body-file');
      }
      let body = options.body;
      try {
        if (options['body-file'] !== undefined) body = readFileSync(options['body-file'], 'utf8');
        if (body === undefined) body = process.stdin.isTTY ? '' : readFileSync(0, 'utf8');
      } catch {
        throw new Error('fleet-remote: cannot read message body');
      }
      const paths = options.paths?.split(',').map((path) => path.trim());
      const { ids } = await call('send', { to, topic, subject, type, authorized, from, body,
        reply_to: options['reply-to'], refs: { branch, pr, paths } });
      for (const id of ids) print(`sent ${type} -> ${to} id=${id}`);
      return;
    }
    case 'poll': {
      const { lane, messages } = await call('poll');
      if (options.json) return print(JSON.stringify(messages, null, 2));
      return printPoll(lane, messages, config.suffix);
    }
    case 'read': {
      if (!options.id) throw new Error('fleet-remote: read needs --id');
      const { message } = await call(`read?${new URLSearchParams({ id: options.id })}`);
      return print(JSON.stringify(message, null, 2));
    }
    case 'done':
    case 'ack': {
      if (!options.id) throw new Error(`fleet-remote: ${command} needs --id`);
      await call(command, { id: options.id, body: command === 'ack' ? options.body : undefined });
      return print(`${command}: ${options.id}`);
    }
    case 'wait': return wait(config, options);
  }
}

try {
  await main();
} catch (error) {
  printError(error instanceof HttpError || error.message.startsWith('fleet-remote:') ? error :
    new Error(`fleet-remote: request failed (${error.cause?.code ?? error.name})`));
  process.exitCode = 2;
}
