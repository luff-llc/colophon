// A load driver for one home: synthetic devices against a local relay, over real HTTP and
// WebSockets, with real signed calls. Not a test (`bun test` does not run it), and never pointed
// at a staging or production home: it starts its own relay (`serve.js`) on 127.0.0.1.
//
//   bun relay/test/load/rush.js --fixture <file> [--wasm <module>] [options]
//
// The fixture is a set of synthetic libraries, each its own account, written by the ignored Rust
// test `write_load_fixture` (crates/colophon-home-wasm/tests/v06_relay_load_fixture.rs, with
// COLOPHON_LOAD_LIBRARIES). The driver uploads each library's history to its own home slot and
// writes a few records there; with more slots than libraries (`--libraries` above the fixture's
// count, or `--distinct L`), slot k holds a copy of library k mod L at a base of its own.
//
// Two loads, run together:
//
// - The rush (`--rush N`, default the number of libraries): N devices arrive, one per library,
//   spread over `--spread-ms` (0: all at once), at most `--concurrency` in flight. Each opens
//   the app: reads the change feed, reads the records in one batch, writes one record, mints a
//   stream ticket and opens its stream (`--no-stream` skips the last two). A 429 or 503 is
//   retried after its Retry-After (capped at 30 s) plus jitter, with a fresh call, as the SDKs do.
// - Live fan-out (`--fanout-ms T`, 0 for none): in library 0, every device of the fixture holds
//   a stream; device 0 writes a record every T ms (Tawny writes the reading place about every
//   5 s), and every other device, on the `change` frame, runs a pass: the change feed after its
//   cursor, then the new record. Reported: write to frame, and frame to pass done.
//
// `--hold-s S` keeps everything open S seconds after the rush, to measure what idle streams cost.
// Prints one JSON object: what the devices saw (counts, statuses, latency percentiles) and what
// the relay process used (CPU seconds, worst event loop delay, module calls by op).
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { cp, mkdtemp, readFile, rm } from 'node:fs/promises';
import { createInterface } from 'node:readline';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { startRelay } from '../../relay.js';

const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : fallback;
};
const flag = (name) => args.includes(`--${name}`);
const here = path.dirname(fileURLToPath(import.meta.url));
const target = process.env.CARGO_TARGET_DIR ?? path.join(here, '../../../target');
const wasmFile = opt('wasm', process.env.COLOPHON_HOME_WASM ?? path.join(target, 'wasm32-unknown-unknown/release/colophon_home_wasm.wasm'));
const fixtureFile = opt('fixture');
if (!fixtureFile) {
  console.error('usage: bun relay/test/load/rush.js --fixture <file> [--wasm <module>] [--libraries 200] [--rush N] [--spread-ms 0] [--concurrency 10000] [--no-stream] [--fanout-ms 0] [--fanout-writes 10] [--hold-s 0] [--records 4] [--tick-ms 2000] [--admission off|<json>] [--distinct L] [--addresses A]');
  process.exit(2);
}
const fixture = JSON.parse(await readFile(fixtureFile, 'utf8'));
const libraries = Number(opt('libraries', '200'));
const rushCount = Math.min(Number(opt('rush', String(libraries))), libraries);
const spreadMs = Number(opt('spread-ms', '0'));
const concurrency = Number(opt('concurrency', '10000'));
const streaming = !flag('no-stream');
const fanoutMs = Number(opt('fanout-ms', '0'));
const fanoutWrites = Number(opt('fanout-writes', '10'));
const holdS = Number(opt('hold-s', '0'));
const recordCount = Number(opt('records', '4'));
const tickMs = Number(opt('tick-ms', '2000'));
// `--admission off` turns relay/admission.js off, to compare; `--admission '{"maxInFlight":8}'` sets it.
const admissionArg = opt('admission', null);
const admission = admissionArg === null ? null : admissionArg === 'off' ? { enabled: false } : JSON.parse(admissionArg);

const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');
const stamp = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const prefix = (k) => `/v1/libraries/s${k}`;
// Slot k holds library k mod L (L distinct libraries, each its own account). The first L slots sit
// at their library's own base; a further copy of a library sits at a base of its own.
const distinct = Math.min(fixture.libraries.length, Number(opt('distinct', String(fixture.libraries.length))));
const libraryOf = (k) => fixture.libraries[k % distinct];
const baseOf = (k) => (k < distinct ? libraryOf(k).base : `https://load-copy-${k}.example/v1/libraries/load`);
// Client addresses (`CF-Connecting-IP`, trusted from 127.0.0.1): device k comes from address
// k mod A. `--addresses 1` puts the whole crowd behind one address, as a venue or carrier NAT does.
const addresses = Number(opt('addresses', '1000000'));
const addressOf = (k) => { const a = k % addresses; return `10.${(a >> 16) & 255}.${(a >> 8) & 255}.${a & 255}`; };

function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map((key) => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
  }
  return JSON.stringify(value);
}

// Signing keys, imported once per device.
const keys = await Promise.all(fixture.devices.map(async (d) => ({
  id: d.id,
  point: Buffer.concat([Buffer.from([4]), Buffer.from(d.key.x, 'base64url'), Buffer.from(d.key.y, 'base64url')]).toString('base64'),
  key: await crypto.subtle.importKey('jwk', d.key, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']),
})));

let clockAt = () => fixture.now;
/** `Authorization` for one request by device `d` of library `k` (path relative to the base). */
async function authorization(k, d, method, relative, body = '', purpose) {
  purpose ??= relative === '/stream/ticket' ? 'colophon.home.stream'
    : (method === 'GET' || relative === '/records/batch' ? 'colophon.home.read' : 'colophon.home.write');
  const { id, point, key } = keys[d];
  const bytes = Buffer.from(canonical({
    protocol: 'colophon/call/5', account: libraryOf(k).account, asOf: libraryOf(k).asOf, audience: baseOf(k), purpose,
    signer: { member: id }, key: point, args: { method, path: relative, body: sha(body) },
    requestId: randomBytes(32).toString('base64url'), created: stamp(clockAt()),
  }));
  const signature = Buffer.from(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, bytes));
  const envelope = { body: bytes.toString('base64'), signature: signature.toString('base64') };
  return `Colophon ${Buffer.from(JSON.stringify(envelope)).toString('base64url')}`;
}

// ---------------------------------------------------------------------------------------------
// Setup: one slot with the history and a few records, copied to every library.

const dataDir = await mkdtemp(path.join(tmpdir(), 'colophon-load-'));
const t0 = Date.now();
clockAt = () => fixture.now + (Date.now() - t0);
const records = [];
{
  const setup = await startRelay({
    port: 0, host: '127.0.0.1', dataDir, tickMs: 0, clock: clockAt, limits: { requestsPerMinute: 0 },
    libraries: Object.fromEntries(Array.from({ length: Math.min(distinct, libraries) }, (_, j) =>
      [`s${j}`, { home: true, account: libraryOf(j).account, base: baseOf(j) }])),
    home: { key: fixture.homeKey, wasm: wasmFile },
  });
  for (let j = 0; j < Math.min(distinct, libraries); j++) {
    const url = (relative) => `http://127.0.0.1:${setup.port}${prefix(j)}${relative}`;
    const up = await fetch(url('/authority'), { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ from: 1, entries: libraryOf(j).entries, receipts: [] }) });
    if (up.status !== 200) throw new Error(`history upload: ${up.status} ${await up.text()}`);
    for (let i = 0; i < recordCount; i++) {
      const body = `synthetic record ${i} `.repeat(40);
      const relative = `/records/blobs/${sha(body)}`;
      const r = await fetch(url(relative), { method: 'PUT', body,
        headers: { 'if-none-match': '*', authorization: await authorization(j, 0, 'PUT', relative, body) } });
      if (r.status !== 201) throw new Error(`setup write: ${r.status} ${await r.text()}`);
      if (j === 0) records.push(`blobs/${sha(body)}`);
    }
  }
  await setup.close();
}
for (let k = distinct; k < libraries; k++) await cp(path.join(dataDir, `s${k % distinct}`), path.join(dataDir, `s${k}`), { recursive: true });
const config = {};
for (let k = 0; k < libraries; k++) config[`s${k}`] = { home: true, account: libraryOf(k).account, base: baseOf(k) };

const child = spawn(process.execPath, [path.join(here, 'serve.js')], { stdio: ['pipe', 'pipe', 'inherit'] });
const out = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
child.stdin.write(JSON.stringify({ wasm: wasmFile, dataDir, libraries: config, homeKey: fixture.homeKey,
  now: fixture.now, t0, tickMs, admission }) + '\n');
const { port } = JSON.parse((await out.next()).value);
const stats = async () => { child.stdin.write('stats\n'); return JSON.parse((await out.next()).value); };
await stats(); // reset the counters: setup and start-up are not measured

// ---------------------------------------------------------------------------------------------
// Measuring.

const pct = (list, p) => {
  if (!list.length) return null;
  const sorted = [...list].sort((a, b) => a - b);
  return Math.round(sorted[Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length))]);
};
const summary = (list) => ({ n: list.length, p50: pct(list, 50), p90: pct(list, 90), p99: pct(list, 99), max: pct(list, 100) });
const timings = { changes: [], batch: [], write: [], ticket: [], stream: [], device: [] };
const statuses = {};
const failures = [];
let retries = 0;
const count = (step, status) => { statuses[`${step} ${status}`] = (statuses[`${step} ${status}`] ?? 0) + 1; };

/** One request by device `d` of library `k`, retried on 429 and 503 with a fresh call. */
async function send(step, k, d, method, relative, body, extra = {}, deadline = Date.now() + 120_000) {
  for (;;) {
    const start = performance.now();
    let response;
    try {
      response = await fetch(`http://127.0.0.1:${port}${prefix(k)}${relative}`, { method, body,
        headers: { ...extra, 'cf-connecting-ip': addressOf(k), authorization: await authorization(k, d, method, relative, body ?? '') } });
    } catch (error) {
      count(step, 'error');
      throw new Error(`${step}: ${error.message}`);
    }
    const text = await response.text();
    count(step, response.status);
    if ((response.status === 429 || response.status === 503) && Date.now() < deadline) {
      retries += 1;
      const after = Math.min(30, Number(response.headers.get('retry-after') ?? 1)) * 1000;
      await sleep(after * (0.5 + Math.random()));
      continue;
    }
    if (response.status >= 400) throw new Error(`${step}: ${response.status} ${text.slice(0, 120)}`);
    timings[step]?.push(performance.now() - start);
    return { response, text };
  }
}

const sockets = [];
/** Mint a ticket and open a stream; resolves with the socket after `hello`. */
async function openStream(k, d, onFrame = () => {}) {
  const { text } = await send('ticket', k, d, 'POST', '/stream/ticket');
  const { ticket } = JSON.parse(text);
  const start = performance.now();
  const ws = new WebSocket(`ws://127.0.0.1:${port}${prefix(k)}/stream?ticket=${ticket}`, { headers: { 'cf-connecting-ip': addressOf(k) } });
  sockets.push(ws);
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('stream: no hello in 30 s')), 30_000);
    ws.onmessage = (event) => {
      const frame = JSON.parse(event.data);
      if (frame.type === 'hello') { clearTimeout(timer); timings.stream.push(performance.now() - start); resolve(); }
      onFrame(frame);
    };
    ws.onclose = (event) => { clearTimeout(timer); reject(new Error(`stream: closed ${event.code}`)); };
  });
  return ws;
}

/** A device opening the app on library `k`. */
async function device(k) {
  const start = performance.now();
  try {
    await send('changes', k, 0, 'GET', '/changes');
    const batch = JSON.stringify({ paths: records });
    await send('batch', k, 0, 'POST', '/records/batch', batch, { 'content-type': 'application/json' });
    const body = `rush ${k} ${randomBytes(8).toString('hex')}`;
    await send('write', k, 0, 'PUT', `/records/blobs/${sha(body)}`, body, { 'if-none-match': '*' });
    if (streaming) await openStream(k, 0);
    timings.device.push(performance.now() - start);
  } catch (error) {
    failures.push(error.message);
  }
}

// Live fan-out in library 0: every device streams; device 0 writes every `fanoutMs`.
const fanout = { frame: [], pass: [], missed: 0 };
async function liveFanout() {
  const pending = new Map(); // path -> time written
  const cursors = new Map();
  const devices = keys.map((_, d) => d);
  for (const d of devices) {
    // A stream that cannot open is a failure to report, not the end of the run.
    await openStream(0, d, (frame) => {
      if (frame.type === 'hello') cursors.set(d, frame.cursor);
      if (frame.type !== 'change' || d === 0) return;
      const written = pending.get(frame.entry.path);
      if (written === undefined) return;
      const seen = performance.now();
      fanout.frame.push(seen - written);
      const after = cursors.get(d);
      cursors.set(d, frame.cursor);
      (async () => {
        await send('fanout-changes', 0, d, 'GET', after ? `/changes?after=${encodeURIComponent(after)}` : '/changes');
        await send('fanout-read', 0, d, 'GET', `/records/${frame.entry.path}`);
        fanout.pass.push(performance.now() - seen);
      })().catch((error) => { fanout.missed += 1; failures.push(`fanout: ${error.message}`); });
    }).catch((error) => { fanout.missed += 1; failures.push(`fanout stream ${d}: ${error.message}`); });
  }
  for (let i = 0; i < fanoutWrites; i++) {
    const body = `reading place ${i} ${randomBytes(8).toString('hex')}`;
    const relative = `/records/blobs/${sha(body)}`;
    pending.set(relative.slice('/records/'.length), performance.now());
    await send('fanout-write', 0, 0, 'PUT', relative, body, { 'if-none-match': '*' }).catch((error) => failures.push(`fanout write: ${error.message}`));
    await sleep(fanoutMs);
  }
}

// ---------------------------------------------------------------------------------------------
// Run.

const wall = performance.now();
const live = fanoutMs > 0 ? liveFanout().catch((error) => { failures.push(`fanout: ${error.message}`); }) : Promise.resolve();
let inFlight = 0;
const waiting = [];
const slot = async () => { while (inFlight >= concurrency) await new Promise((r) => waiting.push(r)); inFlight += 1; };
const free = () => { inFlight -= 1; waiting.shift()?.(); };
const arrivals = [];
for (let k = 1; k <= rushCount; k++) {
  const at = spreadMs > 0 ? Math.random() * spreadMs : 0;
  arrivals.push(sleep(at).then(slot).then(() => device(k % libraries)).finally(free));
}
await Promise.all(arrivals);
const rushSeconds = (performance.now() - wall) / 1000;
await live;
const during = await stats();
let idle = null;
if (holdS > 0) {
  await sleep(holdS * 1000);
  idle = await stats();
}
for (const ws of sockets) try { ws.close(); } catch {}
child.stdin.write('close\n');
await new Promise((resolve) => child.once('exit', resolve));
await rm(dataDir, { recursive: true, force: true });

console.log(JSON.stringify({
  options: { admission: admission ?? 'default', libraries, rush: rushCount, spreadMs, concurrency, streaming, fanoutMs, fanoutWrites,
    fanoutDevices: fanoutMs > 0 ? keys.length : 0, devicesPerLibrary: keys.length, historyEntries: fixture.libraries[0].entries.length, distinctLibraries: distinct, addresses: Math.min(addresses, rushCount) },
  rushSeconds: Number(rushSeconds.toFixed(2)),
  devicesDone: timings.device.length,
  failures: failures.length,
  firstFailures: [...new Set(failures)].slice(0, 5),
  retries,
  statuses,
  ms: Object.fromEntries(Object.entries(timings).map(([k, v]) => [k, summary(v)])),
  ...(fanoutMs > 0 ? { fanout: { writeToFrameMs: summary(fanout.frame), frameToPassMs: summary(fanout.pass), missed: fanout.missed } } : {}),
  relay: during,
  ...(idle ? { idle } : {}),
}, null, 1));
