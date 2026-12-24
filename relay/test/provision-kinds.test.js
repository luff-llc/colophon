// A paid slot's kinds of data: the token door names them, the operator changes them with
// `PUT /v1/operator/slots/<slot>/kinds`, and the home refuses a data write of another kind
// (`refused:noEntitlement`) while authority, library records, blobs and deletes pass.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { HomeSlot } from '../home.js';
import { kindOfNamespace, kindsAdmit, parseProvisionBody, validKinds } from '../provision.js';
import { startRelay } from '../relay.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const target = process.env.CARGO_TARGET_DIR ?? path.join(here, '../../target');
const wasm = process.env.COLOPHON_HOME_WASM ?? path.join(target, 'wasm32-unknown-unknown/release/colophon_home_wasm.wasm');
const ready = existsSync(wasm);

const PREFIX = 'https://home.example/v1/libraries/';
const TOKEN = 'operator-token-0123456789abcdef';
const ACCOUNT = 'ab'.repeat(32);
const SLOT = 'kslot00000a';
const AUTHOR = 'a'.repeat(32);
const sha = (b) => createHash('sha256').update(b).digest('hex');
const BEARER = { authorization: `Bearer ${TOKEN}` };
const JSON_TYPE = { 'content-type': 'application/json' };

describe('kinds', () => {
  test('namespaces map to kinds; library is always writable', () => {
    assert.equal(kindOfNamespace('listening.podcasts'), 'podcasts');
    assert.equal(kindOfNamespace('listening'), 'podcasts');
    assert.equal(kindOfNamespace('reading.books'), 'books');
    assert.equal(kindOfNamespace('reading.projects'), 'books');
    assert.equal(kindOfNamespace('reading.saved'), 'saved');
    for (const ns of ['notes', 'notes.pages', 'marks', 'connections']) assert.equal(kindOfNamespace(ns), 'notes');
    for (const ns of ['library', 'library.purchases']) assert.equal(kindOfNamespace(ns), null);
    // Another app's section is its own kind, and can't pass for a kind someone else paid for.
    for (const ns of ['kitchen', 'kitchen.lists']) assert.equal(kindOfNamespace(ns), 'kitchen');
    assert.equal(kindOfNamespace('games.forme'), 'games');
    assert.equal(kindOfNamespace('listeningx'), 'listeningx');
    for (const ns of ['podcasts', 'books.x', 'saved', 'other']) assert.equal(kindOfNamespace(ns), 'other');
  });

  test('kindsAdmit reads the namespace after the author, and limits only ops, state and history', () => {
    const p = (dir, ns) => `${dir}/${AUTHOR}/${ns}/000000000001-x.json`;
    const podcasts = ['podcasts'];
    assert.equal(kindsAdmit(podcasts, p('ops', 'listening.podcasts')), true);
    assert.equal(kindsAdmit(podcasts, p('state', 'listening.queue')), true);
    assert.equal(kindsAdmit(podcasts, p('ops', 'reading.books')), false);
    assert.equal(kindsAdmit(podcasts, p('history', 'notes')), false);
    assert.equal(kindsAdmit(podcasts, p('ops', 'games.forme')), false);
    assert.equal(kindsAdmit(podcasts, p('ops', 'podcasts')), false);
    assert.equal(kindsAdmit(['kitchen'], p('ops', 'kitchen')), true);
    assert.equal(kindsAdmit(['kitchen'], p('ops', 'notes')), false);
    assert.equal(kindsAdmit(podcasts, p('ops', 'library')), true);
    assert.equal(kindsAdmit(podcasts, p('state', 'library.purchases')), true);
    assert.equal(kindsAdmit(podcasts, `blobs/${sha('x')}`), true);
    assert.equal(kindsAdmit(['*'], p('ops', 'games.forme')), true);
    assert.equal(kindsAdmit(undefined, p('ops', 'reading.books')), true);
  });

  test('validKinds and the door body', () => {
    assert.equal(validKinds(['podcasts']), true);
    assert.equal(validKinds(['*']), true);
    for (const bad of [[], 'podcasts', [''], ['Podcasts'], [1], Array(17).fill('a')]) assert.equal(validKinds(bad), false, JSON.stringify(bad));
    const body = (o) => Buffer.from(JSON.stringify(o));
    assert.deepEqual(parseProvisionBody(body({ slot: SLOT, base: PREFIX + SLOT, account: ACCOUNT, kinds: ['saved', 'books', 'saved'] })),
      { slot: SLOT, base: PREFIX + SLOT, account: ACCOUNT, kinds: ['books', 'saved'] });
    assert.deepEqual(parseProvisionBody(body({ slot: SLOT, base: PREFIX + SLOT, account: ACCOUNT })), { slot: SLOT, base: PREFIX + SLOT, account: ACCOUNT });
    assert.equal(parseProvisionBody(body({ slot: SLOT, base: PREFIX + SLOT, account: ACCOUNT, kinds: [] })), null);
  });
});

describe('the home refuses a write outside the slot kinds', () => {
  class HttpError extends Error {
    constructor(status, message, headers = {}, extra = {}) { super(message); this.status = status; this.headers = headers; Object.assign(this, extra); }
  }
  /** A home slot with its judgement and storage stubbed: only the kinds branch is real. */
  function slot(kinds) {
    const h = Object.create(HomeSlot.prototype);
    const seen = { stored: 0, completed: [] };
    Object.assign(h, {
      deps: { HttpError, kinds: () => kinds },
      slot: { current: new Map() },
      lock: (fn) => fn(),
      access: async () => ({ reserve: { key: 'k' } }),
      complete: async (key, how) => { seen.completed.push([key, how]); },
      putRecord: async () => { seen.stored += 1; },
      suspended: false,
      suspensionUncertain: false,
    });
    return { h, seen };
  }
  const url = new URL('https://home.example/x');
  const put = (h, rest) => h.lockedWrite({}, {}, url, 'records', rest, Buffer.from('{}'), 'call', {});

  test('another kind: 403 refused:noEntitlement, nothing stored, the reservation ended', async () => {
    const { h, seen } = slot(['podcasts']);
    await assert.rejects(put(h, `ops/${AUTHOR}/reading.books/000000000001-x.json`), (e) => e.status === 403 && e.result === 'refused:noEntitlement');
    assert.equal(seen.stored, 0);
    assert.deepEqual(seen.completed, [['k', 'completed']]);
  });

  test('its own kind, library records, blobs, a rented slot and an unlimited slot are stored', async () => {
    for (const [kinds, rest] of [
      [['podcasts'], `ops/${AUTHOR}/listening.podcasts/000000000001-x.json`],
      [['podcasts'], `state/${AUTHOR}/library/catalog.json`],
      [['podcasts'], `blobs/${sha('x')}`],
      [['*'], `ops/${AUTHOR}/games.forme/000000000001-x.json`],
      [undefined, `ops/${AUTHOR}/reading.books/000000000001-x.json`],
    ]) {
      const { h, seen } = slot(kinds);
      await put(h, rest);
      assert.equal(seen.stored, 1, rest);
    }
  });
});

describe('the door and the operator set a slot kinds', { skip: ready ? false : `build the module first (${wasm})` }, () => {
  let dir; let running; let key;
  const now = Date.parse('2026-12-06T00:00:00Z');
  before(async () => {
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    key = await crypto.subtle.exportKey('jwk', pair.privateKey);
    dir = await mkdtemp(path.join(tmpdir(), 'colophon-kinds-'));
    running = await startRelay({
      port: 0, dataDir: dir, tickMs: 0, clock: () => now, home: { wasm, key },
      provision: { enabled: true, prefix: PREFIX, gate: 'token', tokenSha256: sha(TOKEN) },
      limits: { requestsPerMinute: 0 },
    });
  });
  after(async () => { if (running) await running.close(); if (dir) await rm(dir, { recursive: true, force: true }); });
  const base = () => `http://127.0.0.1:${running.port}`;
  const stateOf = async (slot) => (await fetch(`${base()}/v1/operator/slots/${slot}`, { headers: BEARER })).json();
  const setKinds = (slot, generation, body) => fetch(`${base()}/v1/operator/slots/${slot}/kinds?generation=${generation}`,
    { method: 'PUT', headers: { ...BEARER, ...JSON_TYPE }, body: typeof body === 'string' ? body : JSON.stringify(body) });

  test('the token door stores kinds; the operator reads and changes them by generation', async () => {
    const r = await fetch(`${base()}/v1/provision`, { method: 'POST', headers: { ...BEARER, ...JSON_TYPE },
      body: JSON.stringify({ slot: SLOT, base: PREFIX + SLOT, account: ACCOUNT, kinds: ['podcasts'] }) });
    assert.equal(r.status, 200, await r.text());
    const first = await stateOf(SLOT);
    assert.deepEqual(first.kinds, ['podcasts']);

    const stale = await setKinds(SLOT, '0'.repeat(32), { kinds: ['*'] });
    assert.equal(stale.status, 409);
    assert.equal((await stale.json()).result, 'refused:staleGeneration');
    for (const bad of [{ kinds: [] }, { kinds: ['*'], more: 1 }, '[]', 'nope']) {
      assert.equal((await setKinds(SLOT, first.generation, bad)).status, 400, JSON.stringify(bad));
    }
    assert.equal((await setKinds(SLOT, first.generation, { kinds: ['saved', 'podcasts'] })).status, 204);
    const second = await stateOf(SLOT);
    assert.deepEqual(second.kinds, ['podcasts', 'saved']);
    assert.equal(second.generation, first.generation, 'kinds do not change the generation');

    const unauth = await fetch(`${base()}/v1/operator/slots/${SLOT}/kinds?generation=${first.generation}`,
      { method: 'PUT', headers: JSON_TYPE, body: JSON.stringify({ kinds: ['*'] }) });
    assert.equal(unauth.status, 403);
    assert.equal((await fetch(`${base()}/v1/operator/slots/${SLOT}/kinds`, { headers: BEARER })).status, 405);
  });

  test('a slot without kinds shows none and takes every kind', async () => {
    const other = 'kslot00000b';
    const r = await fetch(`${base()}/v1/provision`, { method: 'POST', headers: { ...BEARER, ...JSON_TYPE },
      body: JSON.stringify({ slot: other, base: PREFIX + other, account: ACCOUNT }) });
    assert.equal(r.status, 200);
    assert.equal((await stateOf(other)).kinds, undefined);
  });
});
