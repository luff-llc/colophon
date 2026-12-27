// Admission in front of the home module (relay/admission.js): possession before cost, budgets per
// key and per signer, turns and shedding. Unit tests on the class, with real P-256 signatures.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import net from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { Admission, admissionOptions, parseCall } from '../admission.js';
import { startRelay } from '../relay.js';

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
const url = new URL('http://relay.invalid/v1/libraries/home/records/x');

test('settings: unknown or bad values refuse start-up', () => {
  assert.throws(() => admissionOptions({ nope: 1 }), /not an admission setting/);
  assert.throws(() => admissionOptions({ maxInFlight: 0 }), /positive integer/);
  assert.throws(() => admissionOptions({ enabled: 'yes' }), /true or false/);
  assert.equal(admissionOptions({ retryJitterS: 0 }).retryJitterS, 0);
});

test('a call whose signature does not verify is refused before any cost, as badSignature', async () => {
  const a = new Admission({}, HttpError);
  const k = await keyPair();
  await assert.rejects(a.admit(req(await header(k, { tamper: true })), 'records', url),
    (e) => e.status === 403 && e.body.result === 'badSignature');
  const done = await a.admit(req(await header(k)), 'records', url);
  done(200);
  assert.equal(a.stats().badSignature, 1);
});

test('what cannot be parsed with certainty is passed on to the module unjudged', async () => {
  const a = new Admission({ perKeyBurst: 1, perKeyPerMinute: 1 }, HttpError);
  for (const h of [undefined, 'Colophon !!!', `Colophon ${Buffer.from('{"body":"x","assertion":{}}').toString('base64url')}`]) {
    for (let i = 0; i < 3; i++) (await a.admit(req(h), 'records', url))(200);
  }
  assert.equal(parseCall('Bearer x'), null);
});

test('a key is charged only once its possession is proved, and over budget gets 429 refused:window', async () => {
  const a = new Admission({ perKeyBurst: 2, perKeyPerMinute: 1, retryJitterS: 0 }, HttpError);
  const k = await keyPair();
  // Forged calls naming the key spend none of its budget.
  for (let i = 0; i < 5; i++) await assert.rejects(a.admit(req(await header(k, { tamper: true })), 'records', url));
  (await a.admit(req(await header(k)), 'records', url))(200);
  (await a.admit(req(await header(k)), 'records', url))(200);
  await assert.rejects(a.admit(req(await header(k)), 'records', url), (e) => {
    assert.equal(e.status, 429);
    assert.equal(e.body.result, 'refused:window');
    assert.ok(Number(e.headers['retry-after']) >= 1);
    return true;
  });
  // Another key is untouched.
  (await a.admit(req(await header(await keyPair())), 'records', url))(200);
});

test('a signer shares one budget across its keys, charged only for calls the module allowed', async () => {
  const a = new Admission({ perSignerBurst: 2, perSignerPerMinute: 1 }, HttpError);
  const id = 'b'.repeat(32);
  // Refused calls (the module answered 403) cost the named signer nothing.
  for (let i = 0; i < 4; i++) (await a.admit(req(await header(await keyPair(), { id })), 'records', url))(403);
  (await a.admit(req(await header(await keyPair(), { id })), 'records', url))(200);
  (await a.admit(req(await header(await keyPair(), { id })), 'records', url))(201);
  // Its budget is spent: a third key acting for it (an agent, a link) is refused early.
  await assert.rejects(a.admit(req(await header(await keyPair(), { id })), 'records', url), { status: 429 });
  assert.equal(a.stats().signerLimited, 1);
});

test('turns: at most maxInFlight run, the rest wait in order, and past the queue a 503 with Retry-After', async () => {
  const a = new Admission({ maxInFlight: 2, maxQueue: 1, queueMs: 60_000 }, HttpError);
  const first = await a.admit(req(), 'records', url);
  const second = await a.admit(req(), 'changes', url);
  let third = null;
  const waiting = a.admit(req(), 'records', url).then((done) => { third = done; });
  await assert.rejects(a.admit(req(), 'records', url), (e) => e.status === 503 && Number(e.headers['retry-after']) >= 1);
  assert.equal(third, null);
  first(200);
  await waiting;
  assert.equal(a.stats().running, 2);
  second(200); third(200);
  assert.deepEqual([a.stats().running, a.stats().waiting], [0, 0]);
});

test('a request that waits longer than queueMs is shed with 503', async () => {
  const a = new Admission({ maxInFlight: 1, queueMs: 20 }, HttpError);
  const first = await a.admit(req(), 'records', url);
  await assert.rejects(a.admit(req(), 'records', url), { status: 503 });
  first(200);
  assert.equal(a.stats().running, 0);
});

test('history uploads, pending objects and long polls take no turn', async () => {
  const a = new Admission({ maxInFlight: 1, maxQueue: 1, queueMs: 60_000 }, HttpError);
  const busy = await a.admit(req(), 'records', url);
  (await a.admit(req(), 'authority', url))(200);
  (await a.admit(req(), 'pending', url))(200);
  (await a.admit(req(), 'changes', new URL('http://relay.invalid/v1/libraries/home/changes?wait=30')))(200);
  busy(200);
});

test('done is idempotent', async () => {
  const a = new Admission({ maxInFlight: 1 }, HttpError);
  const done = await a.admit(req(), 'records', url);
  done(200); done(200);
  assert.equal(a.stats().running, 0);
});

test('a body gives its turn away while it arrives and takes one again when it is here', async () => {
  const a = new Admission({ maxInFlight: 1, queueMs: 20 }, HttpError);
  const slow = req(); let arrive;
  const done = await a.admit(slow, 'requests', url);
  const body = a.whileReading(slow, () => new Promise((resolve) => { arrive = resolve; }));
  const other = await a.admit(req(), 'head', url);
  arrive('body');
  await assert.rejects(body, { status: 503 }, 'the turn is taken: it waited as any other');
  done(503);
  assert.equal(a.stats().running, 1, 'what holds no turn gives none back');
  other(200);
  assert.equal(a.stats().running, 0);
});

// Asking to join is open to anyone, so anyone can send its body a byte at a time, or in pieces that never end.
test('slow uploads to one library keep no other library waiting', { skip: existsSync(wasm) ? false : `build the module first (${wasm})` }, async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'colophon-admission-'));
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const slot = (name, digit) => ({ home: true, base: `https://${name}.example`, account: digit.repeat(64) });
  const running = await startRelay({ port: 0, dataDir: dir, tickMs: 0, libraries: { a: slot('a', 'a'), b: slot('b', 'b') },
    home: { wasm, key: await crypto.subtle.exportKey('jwk', pair.privateKey) }, admission: { maxInFlight: 2, queueMs: 200 } });
  const sockets = [];
  const open = (head) => new Promise((resolve, reject) => {
    const socket = net.connect(running.port, '127.0.0.1', () => { socket.write(`${head}\r\nHost: a\r\n`); resolve(socket); });
    socket.on('error', reject); socket.resume(); sockets.push(socket);
  });
  const head = () => fetch(`http://127.0.0.1:${running.port}/v1/libraries/b/head`);
  try {
    assert.equal((await head()).status, 404, 'a home that is not appointed yet');
    for (let i = 0; i < 2; i++) (await open('POST /v1/libraries/a/requests HTTP/1.1')).write('Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{');
    for (let i = 0; i < 2; i++) (await open('GET /v1/libraries/a/requests HTTP/1.1')).write('Transfer-Encoding: chunked\r\n\r\n');
    await new Promise((resolve) => { setTimeout(resolve, 100); });
    assert.equal((await head()).status, 404, 'not 503');
  } finally {
    for (const socket of sockets) socket.destroy();
    await running.close(); await rm(dir, { recursive: true, force: true });
  }
});
