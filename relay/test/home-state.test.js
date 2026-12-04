// Checkpoint loss is an operator recovery, never permission to initialize a retained slot.
// Real appointed and stopped histories are covered by v05_relay_stopped.rs.
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { startRelay } from '../relay.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const target = process.env.CARGO_TARGET_DIR ?? path.join(here, '../../target');
const wasm = process.env.COLOPHON_HOME_WASM ?? path.join(target, 'wasm32-unknown-unknown/release/colophon_home_wasm.wasm');
const ready = existsSync(wasm);
if (!ready && (process.env.CI || process.env.COLOPHON_REQUIRE_RELAY)) throw new Error(`Home module missing: ${wasm}`);
const ACCOUNT = 'ab'.repeat(32);
const PREFIX = 'https://home.example/v1/libraries/';
const NOW = Date.parse('2026-11-16T00:00:00Z');

async function snapshot(dir) {
  const out = {};
  async function walk(at, prefix) {
    for (const entry of (await readdir(at, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name))) {
      const name = prefix + entry.name;
      if (entry.isDirectory()) { out[name + '/'] = null; await walk(path.join(at, entry.name), name + '/'); }
      else out[name] = (await readFile(path.join(at, entry.name))).toString('base64');
    }
  }
  await walk(dir, '');
  return out;
}

describe('home checkpoint recovery', { skip: ready ? false : 'module not built' }, () => {
  let key;
  before(async () => {
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    key = await crypto.subtle.exportKey('jwk', pair.privateKey);
  });
  const start = (dir, extra = {}) => startRelay({
    port: 0, dataDir: dir, tickMs: 0, clock: () => NOW,
    home: { wasm, key }, libraries: { home: { home: true, base: PREFIX + 'home', account: ACCOUNT } },
    ...extra,
  });

  test('a genuinely empty slot opens without a checkpoint', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'colophon-state-'));
    let running;
    try {
      await mkdir(path.join(dir, 'home/records/empty'), { recursive: true });
      await writeFile(path.join(dir, 'home/log.jsonl'), '');
      running = await start(dir);
      const r = await fetch(`http://127.0.0.1:${running.port}/v1/libraries/home`);
      assert.equal(r.status, 200);
      assert.deepEqual((await r.json()).layouts, [2]);
      assert.ok(await readFile(path.join(dir, 'home/home-state.json')));
    } finally { await running?.close(); await rm(dir, { recursive: true, force: true }); }
  });

  for (const [name, bytes] of [
    ['records/unrecognized-file', 'held'],
    ['log.jsonl', '{"path":"authority/00000001.json","deleted":true}\n'],
    ['replay.log', ''], ['alive.json', '{}'], ['forward.json', '{}'],
  ]) test(`a missing checkpoint with only ${name} refuses startup without writes`, async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'colophon-state-'));
    try {
      await mkdir(path.join(dir, 'home/records'), { recursive: true });
      await mkdir(path.join(dir, 'home/tmp'), { recursive: true });
      await writeFile(path.join(dir, 'home/tmp/keep-me'), 'untouched');
      await writeFile(path.join(dir, 'home', name), bytes);
      const before = await snapshot(dir);
      await assert.rejects(start(dir), /Home slot home: cannot open .*home-state\.json/);
      assert.deepEqual(await snapshot(dir), before);
    } finally { await rm(dir, { recursive: true, force: true }); }
  });

  for (const bytes of ['', '{', '{}', 'null', '""', '"bad state"']) {
    test(`an existing invalid checkpoint ${JSON.stringify(bytes)} refuses even an otherwise empty slot`, async () => {
      const dir = await mkdtemp(path.join(tmpdir(), 'colophon-state-'));
      try {
        await mkdir(path.join(dir, 'home'), { recursive: true });
        await writeFile(path.join(dir, 'home/home-state.json'), bytes);
        const before = await snapshot(dir);
        await assert.rejects(start(dir), /Home slot home: cannot open .*home-state\.json/);
        assert.deepEqual(await snapshot(dir), before);
      } finally { await rm(dir, { recursive: true, force: true }); }
    });
  }

  test('a bad provisioned slot returns 503, leaves other slots serving, and retries after restore', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'colophon-state-'));
    let running;
    const errors = [];
    const log = console.error;
    console.error = (...args) => errors.push(args.join(' '));
    try {
      // Crash-like boundary: a durable provision row, but the checkpoint is damaged before
      // the first open. The valid backup belongs to the same key and synthetic account.
      running = await start(dir, {
        tracing: true,
        provision: { enabled: true, prefix: PREFIX, slotPattern: '^[a-z]{4,64}$' },
        hook: async (point) => {
          if (point !== 'provision written') return;
          await mkdir(path.join(dir, 'broken'), { recursive: true });
          await writeFile(path.join(dir, 'broken/home-state.json'), '{}');
        },
      });
      const base = `http://127.0.0.1:${running.port}`;
      const r = await fetch(base + '/v1/provision', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ slot: 'broken', base: PREFIX + 'broken', account: ACCOUNT }),
      });
      assert.equal(r.status, 503);
      assert.deepEqual(await r.json(), { result: 'unavailable' });
      const before = await snapshot(dir);
      for (const [method, suffix, body] of [['GET', '', undefined], ['POST', '/authority', '{"from":1,"entries":[],"receipts":[]}']]) {
        const answer = await fetch(base + '/v1/libraries/broken' + suffix, {
          method, headers: { 'content-type': 'application/json' }, body,
        });
        assert.equal(answer.status, 503);
        assert.deepEqual(await answer.json(), { result: 'unavailable' });
      }
      assert.deepEqual(await snapshot(dir), before);
      assert.equal((await fetch(base + '/v1/libraries/home')).status, 200);
      assert.ok(errors.length >= 3);
      assert.ok(errors.every((line) => line.includes('broken') && line.includes('home-state.json')));
      const backup = await readFile(path.join(dir, 'home/home-state.json'));
      await writeFile(path.join(dir, 'broken/home-state.json'), backup);
      assert.equal((await fetch(base + '/v1/libraries/broken')).status, 200, 'retry uses the restored checkpoint');

      // A later restart also isolates a provisioned failure, even when release is due.
      await running.close(); running = null;
      await writeFile(path.join(dir, 'broken/home-state.json'), '{}');
      running = await start(dir, {
        provision: { enabled: true, prefix: PREFIX, slotPattern: '^[a-z]{4,64}$', unclaimedHours: 1 },
        clock: () => NOW + 3_600_000,
      });
      const restarted = `http://127.0.0.1:${running.port}/v1/libraries/`;
      assert.equal((await fetch(restarted + 'home')).status, 200);
      const unavailable = await fetch(restarted + 'broken');
      assert.equal(unavailable.status, 503);
      assert.deepEqual(await unavailable.json(), { result: 'unavailable' });
    } finally { console.error = log; await running?.close(); await rm(dir, { recursive: true, force: true }); }
  });
});

// Direct HomeSlot tests inject disk faults at the same boundary the relay commits mutations.
describe('home slot handles', { skip: ready ? false : 'module not built' }, () => {
  async function slotFixture() {
    const { HomeModule, HomeSlot } = await import('../home.js');
    const module = await HomeModule.load(wasm);
    const dir = await mkdtemp(path.join(tmpdir(), 'colophon-handle-'));
    await mkdir(path.join(dir, 'tmp'));
    const slot = new HomeSlot({
      slot: { root: dir, name: 'test' }, wasm: module,
      key: { memberId: 'ab'.repeat(16) }, clock: () => NOW,
      limits: { requestsPerMinute: 0 },
      deps: { HttpError: class extends Error {
        constructor(status, message) { super(message); this.status = status; }
      } },
    });
    slot.state = module.call({ op: 'init', home: slot.key.memberId, account: ACCOUNT }).state;
    await slot.writeJson('home-state.json', slot.state);
    return { slot, module, dir };
  }

  test('a materialization failure after commit closes reads and mutations until full reconciliation', async () => {
    const { slot, module, dir } = await slotFixture();
    try {
      slot.slot.current = new Map();
      const decoded = JSON.parse(Buffer.from(slot.state, 'base64'));
      decoded.booting = [1, 2].map((seq) => Buffer.from(JSON.stringify({
        body: Buffer.from(JSON.stringify({ seq })).toString('base64'),
      })).toString('base64'));
      const proposed = Buffer.from(JSON.stringify(decoded)).toString('base64');
      const { files } = module.call({ op: 'objects', state: proposed, now: NOW });
      assert.equal(files.length, 2);
      let fail = true;
      slot.slot.replaceRequest = async (p, bytes) => {
        if (fail && p === files[1].path) throw new Error('injected storage quota failure');
        const file = path.join(dir, 'records', p);
        await mkdir(path.dirname(file), { recursive: true });
        await writeFile(file, bytes);
      };
      slot.status();
      const handle = slot.slotHandle;
      await slot.commit(proposed);
      await assert.rejects(slot.materialize(files), /injected storage quota failure/);
      assert.equal(JSON.parse(await readFile(path.join(dir, 'home-state.json'), 'utf8')), proposed);
      assert.equal(slot.needsReconcile, true);
      assert.equal(slot.slotHandle, null);
      assert.throws(() => module.call({ op: 'status', handle, now: NOW }), /unknown slot handle/);
      assert.equal(existsSync(path.join(dir, 'records', files[0].path)), true);
      assert.equal(existsSync(path.join(dir, 'records', files[1].path)), false);
      const unavailable = (error) => error.status === 503;
      assert.throws(() => slot.status(), unavailable);
      await assert.rejects(slot.headEnvelope(), unavailable);
      await assert.rejects(slot.ensureHead(), unavailable);
      await assert.rejects(slot.lock(() => slot.status()), unavailable);
      await assert.rejects(slot.tick(), unavailable);
      assert.equal(slot.needsReconcile, true, 'partial reconciliation must keep the slot closed');
      fail = false;
      const status = await slot.lock(() => slot.status());
      assert.equal(status.held, 2);
      assert.equal(slot.needsReconcile, false);
      for (const file of files) {
        assert.deepEqual(await readFile(path.join(dir, 'records', file.path)), Buffer.from(file.bytes, 'base64'));
      }
      assert.equal(await slot.lock(() => slot.ensureHead()), 'fresh', 'mutations resume after repair');
    } finally { slot.close(); await rm(dir, { recursive: true, force: true }); }
  });

  test('an idle evicted handle reloads transparently from the committed checkpoint', async () => {
    const { slot, module, dir } = await slotFixture();
    const handles = [];
    try {
      const before = slot.status();
      const idle = slot.slotHandle;
      for (let i = 0; i < 256; i++) handles.push(module.call({ op: 'slot_load', state: slot.state }).handle);
      assert.throws(() => module.call({ op: 'status', handle: idle, now: NOW }), /unknown slot handle/);
      assert.deepEqual(slot.status(), before);
      assert.ok(slot.slotHandle > handles.at(-1), 'reload uses a new, never reused ID');
      assert.deepEqual(await slot.lock(() => slot.call({ op: 'resume', now: NOW, alive: null })),
        { ok: true, changed: false });
    } finally {
      slot.close();
      for (const handle of handles) {
        try { module.call({ op: 'slot_unload', handle }); }
        catch (error) { assert.match(error.message, /unknown slot handle/); }
      }
      await rm(dir, { recursive: true, force: true });
    }
  });

  test('an unknown handle is retried at most once', async () => {
    const { slot, module, dir } = await slotFixture();
    const { ModuleError } = await import('../home.js');
    const call = module.call.bind(module);
    let attempts = 0;
    module.call = (request) => {
      if (request.op === 'status' && request.handle != null) {
        attempts++;
        throw new ModuleError('unknown slot handle');
      }
      return call(request);
    };
    try {
      assert.throws(() => slot.status(), /unknown slot handle/);
      assert.equal(attempts, 2);
      assert.equal(slot.slotHandle, null);
    } finally { slot.close(); await rm(dir, { recursive: true, force: true }); }
  });

  test('a failed checkpoint commit unloads the handle and reloads the committed state', async () => {
    const { slot, module, dir } = await slotFixture();
    try {
      const before = slot.state;
      slot.status();
      const oldHandle = slot.slotHandle;
      // Change an otherwise valid booting checkpoint, standing in for a mutation response.
      const decoded = JSON.parse(Buffer.from(before, 'base64'));
      decoded.booting = [Buffer.from('uncommitted').toString('base64')];
      const proposed = Buffer.from(JSON.stringify(decoded)).toString('base64');
      module.call({ op: 'slot_unload', handle: oldHandle });
      slot.slotHandle = module.call({ op: 'slot_load', state: proposed }).handle;
      slot.pendingState = proposed;
      const uncommittedHandle = slot.slotHandle;
      const original = slot.writeJson.bind(slot);
      slot.writeJson = async () => { throw new Error('injected disk failure'); };
      assert.equal(slot.status().held, 0, 'readers see only the committed checkpoint during I/O');
      const committing = slot.commit(proposed);
      await Promise.resolve();
      assert.throws(() => slot.status(), /injected disk failure/, 'reads fail closed while rollback checks disk');
      await assert.rejects(committing, /injected disk failure/);
      assert.equal(slot.slotHandle, null);
      assert.throws(() => module.call({ op: 'status', handle: uncommittedHandle, now: NOW }), /unknown slot handle/);
      assert.equal(slot.state, before);
      assert.equal(JSON.parse(await readFile(path.join(dir, 'home-state.json'), 'utf8')), before);
      slot.writeJson = original;
      assert.equal(slot.status().held, 0);
      assert.notEqual(slot.slotHandle, uncommittedHandle);
    } finally { slot.close(); await rm(dir, { recursive: true, force: true }); }
  });

  test('an uncertain post-rename commit fails closed', async () => {
    const { slot, dir } = await slotFixture();
    try {
      slot.status();
      const decoded = JSON.parse(Buffer.from(slot.state, 'base64'));
      decoded.booting = [Buffer.from('new checkpoint').toString('base64')];
      const proposed = Buffer.from(JSON.stringify(decoded)).toString('base64');
      const write = slot.writeJson.bind(slot);
      slot.writeJson = async (...args) => { await write(...args); throw new Error('directory sync failed'); };
      await assert.rejects(slot.commit(proposed), /directory sync failed/);
      assert.equal(slot.slotHandle, null);
      assert.throws(() => slot.status(), /directory sync failed/);
    } finally { slot.close(); await rm(dir, { recursive: true, force: true }); }
  });

  test('replaced instances reload handles; close and release unload them', async () => {
    const { slot, module, dir } = await slotFixture();
    try {
      const before = slot.status();
      const instance = module.instance;
      module.instance = null;
      assert.deepEqual(slot.status(), before);
      assert.notEqual(module.instance, instance);
      module.instance = { exports: {
        ...module.instance.exports,
        colophon_alloc() { throw new WebAssembly.RuntimeError('injected trap'); },
      } };
      assert.throws(() => module.call({ op: 'limits' }), /injected trap/);
      assert.equal(module.instance, null);
      assert.deepEqual(slot.status(), before, 'a trap also reloads from the committed state');
      const handle = slot.slotHandle;
      slot.slot.released = true;
      assert.throws(() => module.call({ op: 'status', handle, now: NOW }), /unknown slot handle/);
      assert.throws(() => slot.status(), /closed/);
      slot.close(); // idempotent
    } finally { slot.close(); await rm(dir, { recursive: true, force: true }); }
  });

  test('direct stateless module calls remain usable alongside handles', async () => {
    const { slot, module, dir } = await slotFixture();
    try {
      assert.deepEqual(slot.status(), module.call({ op: 'status', state: slot.state, now: NOW }));
      const handle = slot.slotHandle;
      slot.close();
      assert.throws(() => module.call({ op: 'status', handle, now: NOW }), /unknown slot handle/);
      assert.equal(module.call({ op: 'status', state: slot.state, now: NOW }).appointed, false);
    } finally { slot.close(); await rm(dir, { recursive: true, force: true }); }
  });
});
