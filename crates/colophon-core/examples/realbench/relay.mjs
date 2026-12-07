// Real backup loader and loopback carrier. Child stdout is a private protocol pipe.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, lstatSync, realpathSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { HomeSlot } from '../../../../relay/home.js';
import { startRelay } from '../../../../relay/relay.js';

const json = (file) => JSON.parse(readFileSync(file, 'utf8'));
const accountId = /^[a-f0-9]{64}$/;
const memberId = /^[a-f0-9]{32}$/;
const slotName = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const send = (stream, value) => stream.write(JSON.stringify(value) + '\n');

class BenchError extends Error {}

function require(ok, stage) {
  if (!ok) throw new BenchError(stage);
}

// Keep canonical signed audiences and slot IDs as opaque data. The benchmark never resolves
// them on the network. This loader also supplies source descriptors for future dry-run import.
export function loadSlots(dir) {
  require(realpathSync(dir) === dir && (lstatSync(dir).mode & 0o077) === 0, 'fixture directory');
  const config = json(path.join(dir, 'config', 'config.json'));
  const dataDir = path.join(dir, 'data');
  const supplied = new Map(Object.entries(config.libraries ?? {}));
  const table = path.join(dataDir, 'provisioned.json');
  let provisioned = {};
  try { provisioned = json(table); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  for (const [name, entry] of Object.entries(provisioned)) {
    const fixed = supplied.get(name);
    require(!fixed || (fixed.account === entry.account && fixed.base === entry.base), 'slot disagreement');
    supplied.set(name, { home: true, account: entry.account, base: entry.base });
  }
  for (const [name, entry] of supplied) {
    require(slotName.test(name) && entry.home && accountId.test(entry.account), 'unsupported slot');
    const base = new URL(entry.base);
    require(!base.username && !base.password && !base.search && !base.hash
      && base.pathname.replace(/\/$/, '') === `/v1/libraries/${name}`, 'slot audience');
    supplied.set(name, { home: true, account: entry.account, base: entry.base.replace(/\/+$/, '') });
  }
  require(supplied.size > 0, 'no slots');
  return { config, dataDir, libraries: Object.fromEntries(supplied) };
}

async function home(dir, wasm, keyFile) {
  const { config, dataDir, libraries } = loadSlots(dir);
  const folded = new Map();
  const opening = new Set();
  const open = HomeSlot.prototype.open;
  const status = HomeSlot.prototype.status;
  HomeSlot.prototype.open = async function () {
    opening.add(this);
    try { return await open.call(this); } finally { opening.delete(this); }
  };
  HomeSlot.prototype.status = function (...args) {
    if (!opening.has(this) || folded.has(this.account)) return status.apply(this, args);
    const start = performance.now();
    const value = status.apply(this, args);
    folded.set(this.account, performance.now() - start);
    return value;
  };
  const relay = await startRelay({
    host: '127.0.0.1', port: 0, tickMs: 0, dataDir, libraries,
    limits: config.limits, stream: config.stream,
    provision: { enabled: false, prefix: config.provision?.prefix,
      slotPattern: config.provision?.slotPattern ?? '^[a-z0-9][a-z0-9._-]{0,63}$',
      maxSlots: config.provision?.maxSlots ?? 200 },
    home: { wasm, key: json(keyFile), moduleMemoryMB: config.home?.moduleMemoryMB },
    resolve: () => { throw new Error('remote peer refused'); },
  });
  // Startup above eagerly opens all configured slots and validates the provision table.
  send(process.stdout, { ready: relay.port });
  const slots = [];
  for (const [name, entry] of Object.entries(libraries)) {
    const slot = await relay.relay.slot(name);
    const paths = [...slot.current.keys()].sort();
    const operations = paths.filter((p) => p.startsWith('ops/'));
    const namespaces = new Set(operations.map((p) => p.split('/')[2]));
    const kinds = { 'reading.books': 'books', 'reading.saved': 'read-later', 'listening.podcasts': 'listening', notes: 'notebooks' };
    slots.push({
      root: slot.root, account: entry.account, base: entry.base, home: slot.home.key.memberId, paths,
      summary: { prefix: entry.account.slice(0, 8),
        kind: [...new Set([...namespaces].map((n) => kinds[n] ?? 'other'))].sort().join(', ') || 'empty',
        entries: paths.filter((p) => /^authority\/[0-9]+\.json$/.test(p)).length,
        records: operations.length, bytes: operations.reduce((n, p) => n + slot.current.get(p).size, 0),
        checkpoint_ms: folded.get(entry.account) },
    });
  }
  send(process.stdout, { slots });
  process.stdin.resume();
  await new Promise((resolve) => process.stdin.once('end', resolve));
  await relay.close();
}

function privateKey(file) {
  try {
    if (realpathSync(file) !== file) return false;
    const info = lstatSync(file);
    return info.isFile() && info.uid === process.getuid() && (info.mode & 0o077) === 0 && info.size <= 4096;
  } catch { return false; }
}

function discover(roots, accounts) {
  const candidates = [];
  function walk(dir, depth) {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    try {
      const memberFile = path.join(dir, 'member.json');
      if (privateKey(memberFile)) {
        const m = json(memberFile);
        const file = path.join(dir, 'key.json');
        if (m.format === 'colophon-cli/member/1' && m.joined && !m.controller && accounts.has(m.account)
            && memberId.test(m.member) && privateKey(file)) {
          candidates.push({ account: m.account, member: m.member, path: file, legacy: false });
        }
      }
      if (entries.some((e) => e.name === 'cli.json' && e.isFile())) {
        const m = json(path.join(dir, 'cli.json'));
        const keyDir = typeof m.memberKeys === 'string' && slotName.test(m.memberKeys) ? path.join(dir, m.memberKeys) : dir;
        const file = path.join(keyDir, 'member-keys.bin');
        if (['agent', 'device', 'server'].includes(m.role) && accounts.has(m.account) && privateKey(file)) {
          // Read the local enrollment request's public signing point to identify the key.
          // Never open a private key until Rust matches this identity to a verified read grant.
          const request = path.join(dir, 'private', `join-${m.account}.request`);
          try {
            if (realpathSync(request) === request && lstatSync(request).isFile()) {
              const body = JSON.parse(Buffer.from(json(request).body, 'base64'));
              const signing = Buffer.from(body.member.signing, 'base64');
              if (body.account === m.account && signing.length === 65 && signing[0] === 4) {
                const member = createHash('sha256').update(signing).digest('hex').slice(0, 32);
                candidates.push({ account: m.account, member, path: file, legacy: true });
              }
            }
          } catch { /* enrollment request unavailable */ }
        }
      }
    } catch { /* an unreadable local enrollment is unavailable */ }
    if (depth > 0) {
      for (const entry of entries) {
        if (entry.isDirectory() && !entry.name.startsWith('.')
            && !/^(owner(?:[-_].*)?|controller|records|target|node_modules|private)$/i.test(entry.name)) {
          walk(path.join(dir, entry.name), depth - 1);
        }
      }
    }
  }
  for (const root of roots) {
    try { walk(realpathSync(root), 5); } catch { /* candidate root absent */ }
  }
  return candidates;
}

function loopback(relayPort, slots) {
  const agent = new http.Agent({ keepAlive: true });
  return {
    close: () => agent.destroy(),
    request: ({ url, method, headers, body }) => new Promise((resolve, reject) => {
      const asked = new URL(url);
      const base = slots.find(({ base }) => url.startsWith(`${base}/`))?.base;
      const batch = base !== undefined && asked.pathname === `${new URL(base).pathname}/records/batch`;
      require(base && (method === 'GET' || (method === 'POST' && batch)), 'nonlocal or non-read request');
      const bytes = Buffer.from(body, 'base64');
      const request = http.request({ hostname: '127.0.0.1', port: relayPort, agent, method,
        path: asked.pathname + asked.search,
        headers: { ...Object.fromEntries(headers), 'Content-Length': bytes.length } }, (response) => {
        const chunks = [];
        let size = 0;
        response.on('data', (chunk) => {
          size += chunk.length;
          if (size > 64 * 1024 * 1024) request.destroy(new Error('response bound'));
          else chunks.push(chunk);
        });
        response.once('error', reject);
        response.once('end', () => resolve([response.statusCode,
          Object.entries(response.headers).map(([key, value]) => [key, String(value)]),
          Buffer.concat(chunks).toString('base64')]));
      });
      request.setTimeout(60_000, () => request.destroy(new Error('request timeout')));
      request.once('error', reject);
      request.end(bytes);
    }),
  };
}

async function run(dir, wasm, key, bench, out, inventory = false) {
  // No inherited proxy, relay, home key or tracing environment.
  const options = { stdio: ['pipe', 'pipe', 'ignore'], env: { PATH: process.env.PATH } };
  const start = performance.now();
  const server = spawn(process.execPath, [import.meta.path, 'home', dir, wasm, key], options);
  const serverExit = new Promise((resolve) => server.once('close', resolve));
  const lines = createInterface({ input: server.stdout })[Symbol.asyncIterator]();
  let wire, client;
  let stage = 'readiness';
  try {
    const readyLine = await lines.next();
    require(!readyLine.done, 'relay failed to open the snapshot');
    const ready = JSON.parse(readyLine.value);
    const cold = performance.now() - start;
    require(Number.isInteger(ready.ready) && ready.ready > 0, 'relay readiness');
    stage = 'slot inventory';
    const { slots } = JSON.parse((await lines.next()).value);
    const prefixes = new Set(slots.map((s) => s.summary.prefix));
    require(slots.length === prefixes.size && slots.every((s) => Number.isFinite(s.summary.checkpoint_ms)), 'slot evidence');
    stage = 'client startup';
    wire = loopback(ready.ready, slots);
    client = spawn(bench, [], { ...options, stdio: ['pipe', 'pipe', 'pipe'] });
    let clientError = '';
    client.stderr.on('data', (chunk) => { clientError += chunk.toString(); });
    const clientExit = new Promise((resolve) => client.once('close', resolve));
    const roots = (process.env.REALBENCH_MEMBER_DIRS || '').split(path.delimiter).filter(Boolean);
    send(client.stdin, { slots, candidates: discover(roots, new Set(slots.map((s) => s.account))), now: Date.now(), inventory });
    let clients;
    for await (const line of createInterface({ input: client.stdout })) {
      stage = 'client protocol';
      const message = JSON.parse(line);
      if (message.clients) { clients = message.clients; client.stdin.end(); break; }
      stage = 'loopback exchange';
      send(client.stdin, await wire.request(message));
    }
    // Rust emits static stage names only. No HTTP bodies, keys, paths or error details.
    const code = await clientExit;
    if (code !== 0 || !clients) {
      const stage = clientError.trim();
      throw new BenchError(/^realbench client(?:: [a-z ]+| panic)$/.test(stage) ? stage : 'client process');
    }
    stage = 'write evidence';
    const libraries = slots.map(({ summary }) => ({ ...summary, ...clients.find((c) => c.prefix === summary.prefix) }));
    writeFileSync(out, JSON.stringify({ pid: server.pid, home_cold_start_ms: cold, libraries }) + '\n', { flag: 'wx', mode: 0o600 });
  } catch (error) {
    if (error instanceof BenchError) throw error;
    const code = typeof error.code === 'string' && /^[A-Z0-9_]{1,40}$/.test(error.code) ? ` ${error.code}` : '';
    throw new BenchError(`realbench relay failed in ${stage}${code}`);
  } finally {
    client?.kill();
    wire?.close();
    server.stdin.end();
    await serverExit;
  }
}

if (import.meta.main) {
  try {
    const [command, ...args] = process.argv.slice(2);
    if (command === 'home') await home(...args);
    else if (command === 'trial' || command === 'inventory') await run(...args, command === 'inventory');
    else throw new Error('unknown benchmark command');
  } catch (error) {
    // Never emit untrusted JSON, URLs or exceptions from the relay or the transport.
    process.stderr.write(error instanceof BenchError ? `${error.message}\n` : 'realbench relay failed\n');
    process.exit(1);
  }
}
