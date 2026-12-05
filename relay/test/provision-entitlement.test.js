// The paid home: the provisioning door's "entitlement" gate. A library's App Store proofs (the
// `X-Colophon-Entitlement` header: proofs separated by spaces, each `tx` or `tx~renewal`) must
// cover at least one kind of data for that library before a slot is made. The chain here is a
// test chain made with openssl; its root's hash stands in for Apple's (`rootSha256`, tests only).
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, createPrivateKey, sign } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { coveredKinds, purchaseToken } from '../appstore.js';
import { provisionConfig } from '../provision.js';
import { startRelay } from '../relay.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const target = process.env.CARGO_TARGET_DIR ?? path.join(here, '../../target');
const wasm = process.env.COLOPHON_HOME_WASM ?? path.join(target, 'wasm32-unknown-unknown/release/colophon_home_wasm.wasm');
const ready = existsSync(wasm);

function makeChain() {
  const dir = mkdtempSync(path.join(tmpdir(), 'colophon-chain-'));
  const run = (...args) => execFileSync('openssl', args, { cwd: dir, stdio: 'pipe' });
  writeFileSync(path.join(dir, 'ca.ext'), 'basicConstraints=critical,CA:TRUE\n1.2.840.113635.100.6.2.1=ASN1:NULL\n');
  writeFileSync(path.join(dir, 'leaf.ext'), 'basicConstraints=critical,CA:FALSE\n1.2.840.113635.100.6.11.1=ASN1:NULL\n');
  run('ecparam', '-name', 'secp384r1', '-genkey', '-noout', '-out', 'root.key');
  run('req', '-x509', '-new', '-key', 'root.key', '-sha384', '-days', '3650', '-subj', '/CN=Test Root', '-out', 'root.pem');
  run('ecparam', '-name', 'secp384r1', '-genkey', '-noout', '-out', 'int.key');
  run('req', '-new', '-key', 'int.key', '-subj', '/CN=Test Intermediate', '-out', 'int.csr');
  run('x509', '-req', '-in', 'int.csr', '-CA', 'root.pem', '-CAkey', 'root.key', '-CAcreateserial', '-sha384', '-days', '3650', '-extfile', 'ca.ext', '-out', 'int.pem');
  run('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'leaf.key');
  run('req', '-new', '-key', 'leaf.key', '-subj', '/CN=Test Leaf', '-out', 'leaf.csr');
  run('x509', '-req', '-in', 'leaf.csr', '-CA', 'int.pem', '-CAkey', 'int.key', '-CAcreateserial', '-sha384', '-days', '3650', '-extfile', 'leaf.ext', '-out', 'leaf.pem');
  const der = (name) => run('x509', '-in', name, '-outform', 'der');
  const x5c = ['leaf.pem', 'int.pem', 'root.pem'].map((name) => der(name).toString('base64'));
  return { x5c, leafKey: createPrivateKey(readFileSync(path.join(dir, 'leaf.key'))), root: createHash('sha256').update(der('root.pem')).digest('hex') };
}
const chain = makeChain();
const b64url = (b) => Buffer.from(b).toString('base64url');
function jws(payload, { key = chain.leafKey, x5c = chain.x5c } = {}) {
  const head = b64url(JSON.stringify({ alg: 'ES256', x5c }));
  const body = b64url(JSON.stringify(payload));
  return `${head}.${body}.${b64url(sign('sha256', Buffer.from(`${head}.${body}`), { key, dsaEncoding: 'ieee-p1363' }))}`;
}

// The test chain is made now, so purchases are signed after it: T0 is the real clock, one minute on.
const T0 = Date.now() + 60_000;
const DAY = 86_400_000;
const LIBRARY = 'ab'.repeat(32);
const OTHER = 'cd'.repeat(32);
const SETTINGS = {
  bundles: ['org.luff.taupe', 'org.luff.sepia'],
  products: { 'org.luff.taupe.home.': 'podcasts', 'org.luff.sepia.home.': 'books' },
  rootSha256: chain.root,
};
const purchase = (extra = {}) => ({
  bundleId: 'org.luff.taupe', productId: 'org.luff.taupe.home.yearly', appAccountToken: purchaseToken(LIBRARY),
  originalTransactionId: '2000000001', transactionId: '2000000001', purchaseDate: T0 - 10_000, expiresDate: T0 + 30 * DAY,
  environment: 'Sandbox', signedDate: T0 - 1_000, ...extra,
});
const kinds = async (header, library = LIBRARY, settings = SETTINGS, now = T0) => [...await coveredKinds(header, library, settings, now)].sort();

describe('coveredKinds', () => {
  test('the library token matches the published vector', () => {
    assert.equal(purchaseToken('abc'), '74399513-46f0-12b6-8c2c-4e0119b364ee');
  });

  test('a live purchase tied to the library covers its kind; several proofs cover several kinds', async () => {
    assert.deepEqual(await kinds(jws(purchase())), ['podcasts']);
    const books = jws(purchase({ bundleId: 'org.luff.sepia', productId: 'org.luff.sepia.home.yearly', originalTransactionId: '3' }));
    assert.deepEqual(await kinds(`${jws(purchase())}  ${books}`), ['books', 'podcasts']);
  });

  test('a purchase is never covered for a library it is not tied to', async () => {
    assert.deepEqual(await kinds(jws(purchase()), OTHER), []);
    assert.deepEqual(await kinds(jws(purchase({ appAccountToken: undefined }))), []);
  });

  test('refused: another chain, another bundle, an unknown product, revoked, expired, a changed payload', async () => {
    const other = makeChain();
    assert.deepEqual(await kinds(jws(purchase(), { key: other.leafKey, x5c: other.x5c })), []);
    assert.deepEqual(await kinds(jws(purchase()), LIBRARY, { ...SETTINGS, rootSha256: undefined }), [], 'only Apple\'s root by default');
    assert.deepEqual(await kinds(jws(purchase({ bundleId: 'org.example.app' }))), []);
    assert.deepEqual(await kinds(jws(purchase({ productId: 'org.luff.taupe.tip' }))), []);
    assert.deepEqual(await kinds(jws(purchase({ revocationDate: T0 - 1 }))), []);
    assert.deepEqual(await kinds(jws(purchase({ expiresDate: T0 - 1 }))), []);
    assert.deepEqual(await kinds(jws(purchase()), LIBRARY, { ...SETTINGS, environments: ['Production'] }), []);
    const [h, , s] = jws(purchase()).split('.');
    assert.deepEqual(await kinds(`${h}.${b64url(JSON.stringify(purchase({ appAccountToken: purchaseToken(OTHER) })))}.${s}`, OTHER), []);
  });

  test('an expired purchase counts during the renewal\'s grace period, only for the same subscription', async () => {
    const expired = jws(purchase({ expiresDate: T0 - DAY }));
    const renewal = (extra = {}) => jws({ originalTransactionId: '2000000001', gracePeriodExpiresDate: T0 + DAY, environment: 'Sandbox', signedDate: T0, ...extra });
    assert.deepEqual(await kinds(`${expired}~${renewal()}`), ['podcasts']);
    assert.deepEqual(await kinds(`${expired}~${renewal({ originalTransactionId: '9' })}`), []);
    assert.deepEqual(await kinds(`${expired}~${renewal({ gracePeriodExpiresDate: T0 - 1 })}`), []);
    assert.deepEqual(await kinds(`${jws(purchase({ expiresDate: T0 - DAY, revocationDate: T0 - 2 }))}~${renewal()}`), []);
  });

  test('junk is covered for nothing', async () => {
    for (const h of ['', '   ', 'x', 'a.b.c', '~', undefined]) assert.deepEqual(await kinds(h), [], String(h));
  });
});

describe('the entitlement gate settings', () => {
  const base = { enabled: true, prefix: 'https://home.example/v1/libraries/', gate: 'entitlement' };
  test('needs bundles and products, and is used only with the gate', () => {
    assert.throws(() => provisionConfig(base), /provision\.entitlement/);
    assert.throws(() => provisionConfig({ ...base, entitlement: { bundles: [], products: { a: 'b' } } }), /bundles/);
    assert.throws(() => provisionConfig({ ...base, entitlement: { bundles: ['a'], products: {} } }), /products/);
    assert.throws(() => provisionConfig({ ...base, entitlement: { bundles: ['a'], products: { a: 'b' }, extra: 1 } }), /not a setting/);
    assert.throws(() => provisionConfig({ ...base, entitlement: { bundles: ['a'], products: { a: 'b' }, environments: ['Xcode'] } }), /environments/);
    assert.throws(() => provisionConfig({ ...base, gate: 'open', entitlement: { bundles: ['a'], products: { a: 'b' } } }), /only with gate/);
    assert.throws(() => provisionConfig({ ...base, gate: ['open', 'entitlement'], entitlement: { bundles: ['a'], products: { a: 'b' } } }), /both "open" and "entitlement"/);
    assert.ok(provisionConfig({ ...base, entitlement: { bundles: ['a'], products: { a: 'b' } } }).gates.has('entitlement'));
  });
});

function raw(port, urlPath, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const h = { ...headers };
    if (body !== undefined) h['content-length'] = Buffer.byteLength(body);
    const req = http.request({ host: '127.0.0.1', port, path: urlPath, method, headers: h }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
      res.on('error', reject);
    });
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

describe('the paid door', { skip: ready ? false : `build the module first (${wasm})` }, () => {
  const PREFIX = 'https://home.example/v1/libraries/';
  let dir; let running; let now = T0;
  before(async () => {
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    dir = await mkdtemp(path.join(tmpdir(), 'colophon-prov-paid-'));
    running = await startRelay({
      port: 0, dataDir: dir, tickMs: 0, libraries: {}, clock: () => now,
      home: { wasm, key: await crypto.subtle.exportKey('jwk', pair.privateKey) },
      provision: { enabled: true, prefix: PREFIX, gate: 'entitlement', entitlement: SETTINGS, perAddressPerHour: 3 },
      limits: { requestsPerMinute: 0 },
    });
  });
  after(async () => { if (running) await running.close(); if (dir) await rm(dir, { recursive: true, force: true }); });
  const ask = (slot, headers = {}, account = LIBRARY) => raw(running.port, '/v1/provision', {
    method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify({ slot, base: PREFIX + slot, account }),
  });

  test('no proof, or a proof for another library, is refused:noEntitlement and counted; a covering proof makes the slot', async () => {
    const none = await ask('tpaid000001');
    assert.equal(none.status, 403);
    assert.deepEqual(JSON.parse(none.body), { result: 'refused:noEntitlement' });
    const elsewhere = await ask('tpaid000001', { 'x-colophon-entitlement': jws(purchase()) }, OTHER);
    assert.equal(elsewhere.status, 403);
    const made = await ask('tpaid000001', { 'x-colophon-entitlement': jws(purchase()) });
    assert.equal(made.status, 200, made.body.toString());
    const table = JSON.parse(await readFile(path.join(dir, 'provisioned.json'), 'utf8'));
    assert.deepEqual(JSON.stringify(table).includes('"kinds":["podcasts"]'), true, JSON.stringify(table));
    // Over the address's share, the proof is not even checked.
    assert.equal((await ask('tpaid000002', { 'x-colophon-entitlement': jws(purchase()) })).status, 429);
  });
});
