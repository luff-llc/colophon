// Admission in front of the home module (relay/admission.js): possession before cost, budgets per
// key and per signer, turns and shedding. Unit tests on the class, with real P-256 signatures.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { existsSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import net from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { Admission, admissionOptions, parseCall } from '../admission.js';
import { createRelay, startRelay } from '../relay.js';

const target = process.env.CARGO_TARGET_DIR ?? path.join(path.dirname(fileURLToPath(import.meta.url)), '../../target');
const wasm = process.env.COLOPHON_HOME_WASM ?? path.join(target, 'wasm32-unknown-unknown/release/colophon_home_wasm.wasm');
if (!existsSync(wasm) && process.env.CI) throw new Error(`CI: the home module is missing (${wasm}); run scripts/test-home.sh, which builds it`);

class HttpError extends Error {
  constructor(status, message, headers = {}, body) { super(message); this.status = status; this.headers = headers; this.body = body; }
}

async function keyPair() {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const point = Buffer.from(await crypto.subtle.exportKey('raw', pair.publicKey));
  return { pair, point };
}

/** A `Colophon` header over a minimal call body (the module is not involved here). */
async function header({ pair, point }, { signer = 'member', id = 'a'.repeat(32), tamper = false } = {}) {
  const body = Buffer.from(JSON.stringify({ protocol: 'colophon/call/5', key: point.toString('base64'),
    signer: { [signer]: id }, requestId: randomBytes(32).toString('base64url') }));
  let signature = Buffer.from(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, body));
  if (tamper) signature[5] ^= 1;
  const envelope = { body: body.toString('base64'), signature: signature.toString('base64') };
  return `Colophon ${Buffer.from(JSON.stringify(envelope)).toString('base64url')}`;
}

const req = (authorization) => ({ headers: authorization ? { authorization } : {}, resume() {} });

test('settings: unknown or bad values refuse start-up', () => {
  assert.throws(() => admissionOptions({ nope: 1 }), /not an admission setting/);
  assert.throws(() => admissionOptions({ maxInFlight: 0 }), /positive integer/);
  assert.throws(() => admissionOptions({ enabled: 'yes' }), /true or false/);
  assert.equal(admissionOptions({ retryJitterS: 0 }).retryJitterS, 0);
});

test('a call whose signature does not verify is refused before any cost, as badSignature', async () => {
  const a = new Admission({}, HttpError);
  const k = await keyPair();
  await assert.rejects(a.admit(req(await header(k, { tamper: true })), 'records'),
    (e) => e.status === 403 && e.body.result === 'badSignature');
  const done = await a.admit(req(await header(k)), 'records');
  done(200);
  assert.equal(a.stats().badSignature, 1);
});

test('what cannot be parsed with certainty is passed on to the module unjudged', async () => {
  const a = new Admission({ perKeyBurst: 1, perKeyPerMinute: 1 }, HttpError);
  for (const h of [undefined, 'Colophon !!!', `Colophon ${Buffer.from('{"body":"x","assertion":{}}').toString('base64url')}`]) {
    for (let i = 0; i < 3; i++) (await a.admit(req(h), 'records'))(200);
  }
  assert.equal(parseCall('Bearer x'), null);
});

test('a key is charged only once its possession is proved, and over budget gets 429 refused:window', async () => {
  const a = new Admission({ perKeyBurst: 2, perKeyPerMinute: 1, retryJitterS: 0 }, HttpError);
  const k = await keyPair();
  // Forged calls naming the key spend none of its budget.
  for (let i = 0; i < 5; i++) await assert.rejects(a.admit(req(await header(k, { tamper: true })), 'records'));
  (await a.admit(req(await header(k)), 'records'))(200);
  (await a.admit(req(await header(k)), 'records'))(200);
  await assert.rejects(a.admit(req(await header(k)), 'records'), (e) => {
    assert.equal(e.status, 429);
    assert.equal(e.body.result, 'refused:window');
    assert.ok(Number(e.headers['retry-after']) >= 1);
    return true;
  });
  // Another key is untouched.
  (await a.admit(req(await header(await keyPair())), 'records'))(200);
});

test('a signer shares one budget across its keys, charged only for calls the module allowed', async () => {
  const a = new Admission({ perSignerBurst: 2, perSignerPerMinute: 1 }, HttpError);
  const id = 'b'.repeat(32);
  // Refused calls (the module answered 403) cost the named signer nothing.
  for (let i = 0; i < 4; i++) (await a.admit(req(await header(await keyPair(), { id })), 'records'))(403);
  (await a.admit(req(await header(await keyPair(), { id })), 'records'))(200);
  (await a.admit(req(await header(await keyPair(), { id })), 'records'))(201);
  // Its budget is spent: a third key acting for it (an agent, a link) is refused early.
  await assert.rejects(a.admit(req(await header(await keyPair(), { id })), 'records'), { status: 429 });
  assert.equal(a.stats().signerLimited, 1);
});

test('turns: at most maxInFlight run, the rest wait in order, and past the queue a 503 with Retry-After', async () => {
  const a = new Admission({ maxInFlight: 2, maxQueue: 1, queueMs: 60_000 }, HttpError);
  const first = await a.admit(req(), 'records');
  const second = await a.admit(req(), 'changes');
  let third = null;
  const waiting = a.admit(req(), 'records').then((done) => { third = done; });
  await assert.rejects(a.admit(req(), 'records'), (e) => e.status === 503 && Number(e.headers['retry-after']) >= 1);
  assert.equal(third, null);
  first(200);
  await waiting;
  assert.equal(a.stats().running, 2);
  second(200); third(200);
  assert.deepEqual([a.stats().running, a.stats().waiting], [0, 0]);
});

test('a request that waits longer than queueMs is shed with 503', async () => {
  const a = new Admission({ maxInFlight: 1, queueMs: 20 }, HttpError);
  const first = await a.admit(req(), 'records');
  await assert.rejects(a.admit(req(), 'records'), { status: 503 });
  first(200);
  assert.equal(a.stats().running, 0);
});

test('history uploads and pending objects take no turn', async () => {
  const a = new Admission({ maxInFlight: 1, maxQueue: 1, queueMs: 60_000 }, HttpError);
  const busy = await a.admit(req(), 'records');
  (await a.admit(req(), 'authority'))(200);
  (await a.admit(req(), 'pending'))(200);
  busy(200);
});

test('done is idempotent', async () => {
  const a = new Admission({ maxInFlight: 1 }, HttpError);
  const done = await a.admit(req(), 'records');
  done(200); done(200);
  assert.equal(a.stats().running, 0);
});

test('a body gives its turn away while it arrives, and once it is here it waits for one as long as it takes', async () => {
  const a = new Admission({ maxInFlight: 1, maxQueue: 1, queueMs: 20 }, HttpError);
  const slow = req(); let arrive;
  const done = await a.admit(slow, 'requests');
  const body = a.withoutTurn(slow, () => new Promise((resolve) => { arrive = resolve; }));
  const other = await a.admit(req(), 'head');
  await assert.rejects(a.admit(req(), 'head'), { status: 503 }, 'the turn is taken');
  let read = null;
  body.then((bytes) => { read = bytes; });
  arrive('body');
  await pause(60);
  assert.equal(read, null, 'it has no turn yet, and was not refused after it sent everything');
  other(200);
  assert.equal(await body, 'body');
  done(200);
  assert.deepEqual([a.stats().running, a.stats().waiting], [0, 0]);
});

test('an upload that failed holds no turn and gives none back', async () => {
  const a = new Admission({ maxInFlight: 1 }, HttpError);
  const slow = req();
  const done = await a.admit(slow, 'requests');
  await assert.rejects(a.withoutTurn(slow, async () => { throw new HttpError(408, 'gone'); }), { status: 408 });
  const other = await a.admit(req(), 'head');
  done(408);
  assert.equal(a.stats().running, 1);
  other(200);
  assert.equal(a.stats().running, 0);
});

const pause = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });
const appointable = { skip: existsSync(wasm) ? false : `build the module first (${wasm})` };
/** Runs `body` against a relay with two home slots, a and b, neither appointed yet. */
async function withTwoLibraries(options, body) {
  const dir = await mkdtemp(path.join(tmpdir(), 'colophon-admission-'));
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const slot = (name, digit) => ({ home: true, base: `https://${name}.example`, account: digit.repeat(64) });
  const running = await startRelay({ port: 0, dataDir: dir, tickMs: 0, libraries: { a: slot('a', 'a'), b: slot('b', 'b') },
    home: { wasm, key: await crypto.subtle.exportKey('jwk', pair.privateKey) }, ...options });
  const sockets = [];
  const open = (head) => new Promise((resolve, reject) => {
    const socket = net.connect(running.port, '127.0.0.1', () => { socket.write(`${head}\r\nHost: a\r\n`); resolve(socket); });
    socket.on('error', reject); socket.resume(); sockets.push(socket);
  });
  try { await body({ open, url: (path) => `http://127.0.0.1:${running.port}/v1/libraries/${path}` }); } finally {
    for (const socket of sockets) socket.destroy();
    await running.close(); await rm(dir, { recursive: true, force: true });
  }
}

// Asking to join is open to anyone, so anyone can send its body a byte at a time, or in pieces that never end.
test('slow uploads to one library keep no other library waiting', appointable, () => withTwoLibraries({ admission: { maxInFlight: 2, queueMs: 200 } }, async ({ open, url }) => {
  const head = () => fetch(url('b/head'));
  assert.equal((await head()).status, 404, 'a home that is not appointed yet');
  for (let i = 0; i < 2; i++) (await open('POST /v1/libraries/a/requests HTTP/1.1')).write('Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{');
  for (let i = 0; i < 2; i++) (await open('GET /v1/libraries/a/requests HTTP/1.1')).write('Transfer-Encoding: chunked\r\n\r\n');
  await pause(100);
  assert.equal((await head()).status, 404, 'not 503');
}));

// A body costs its bytes and no more, however small the pieces it comes in: kept apart, each piece costs far more than it holds.
test('a body in one-byte pieces takes no more memory than its bytes', { skip: globalThis.Bun ? false : 'needs Bun, to collect garbage first' }, async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'colophon-pieces-'));
  const relay = await createRelay({ dataDir: dir, libraries: { a: { open: true } }, limits: { requestsPerMinute: 0 } });
  const body = Object.assign(new EventEmitter(), { method: 'PUT', url: '/v1/libraries/a/records/ops/a/notes/n.json', destroyed: false,
    headers: { host: 'a', 'if-none-match': '*', 'content-length': '2000000' }, socket: { remoteAddress: '127.0.0.1' },
    resume() {}, pause() {}, destroy() { this.destroyed = true; } });
  const answer = Object.assign(new EventEmitter(), { headersSent: false, setHeader() {}, removeHeader() {}, getHeaderNames: () => [], writeHead() { return this; }, end() { this.emit('close'); } });
  try {
    relay.listener(body, answer);
    while (!body.listenerCount('data')) await pause(5);
    const used = () => { Bun.gc(true); const m = process.memoryUsage(); return m.heapUsed + m.external; };
    const before = used();
    for (let i = 0; i < 500_000; i++) body.emit('data', Buffer.allocUnsafeSlow(1));
    const grown = used() - before;
    body.emit('aborted');
    assert.ok(grown < 4 * 500_000, `${grown} bytes for 500000`);
  } finally { await relay.close(); await rm(dir, { recursive: true, force: true }); }
});

// The history is taken without a call, so anyone can say that ten megabytes of it are coming and send none.
test('uploads that never come leave room for those that do', appointable, () => withTwoLibraries({}, async ({ open, url }) => {
  for (const length of [4194304, 4194304, 2097152]) {
    (await open('POST /v1/libraries/a/authority HTTP/1.1')).write(`Content-Type: application/json\r\nContent-Length: ${length}\r\n\r\n`);
  }
  await pause(100);
  for (const path of ['b/requests', 'b/authority']) {
    const answer = await fetch(url(path), { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
    assert.notEqual(answer.status, 503, `${path}: ${await answer.text()}`);
  }
}));
