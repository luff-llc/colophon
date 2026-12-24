// A home whose disk is full or nearly full refuses writes early and plainly (507
// refused:diskFull with a Retry-After), says so on /healthz, /metrics and in its log, loses
// nothing (no state ahead of its files, no index apart from its files), and takes writes again
// by itself once space is freed.
import assert from 'node:assert/strict';
import { promises as fsp } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, test } from 'node:test';
import { DISK_FULL, DiskSpace, isDiskFull } from '../disk.js';
import { HomeSlot } from '../home.js';
import { newToken, startRelay } from '../relay.js';

const MiB = 1024 * 1024;
/** A file system of 100 GiB with `free()` bytes available. */
const fakeStatfs = (free) => async () => ({ bsize: 4096, blocks: (100 * 1024 * MiB) / 4096, bavail: Math.floor(free() / 4096), files: 1e6, ffree: 1e6 });
const enospc = () => Object.assign(new Error('ENOSPC: no space left on device'), { code: 'ENOSPC' });
class HttpError extends Error {
  constructor(status, message, headers = {}, body = undefined) { super(message); this.status = status; this.headers = headers; this.body = body; }
}

describe('DiskSpace', () => {
  test('levels: data refused under the reserve, the history only under a sixteenth of it; said once per change', async () => {
    let free = 10_000 * MiB; let t = 0; const said = [];
    const d = new DiskSpace('/x', { statfs: fakeStatfs(() => free), now: () => t, log: (l) => said.push(l) });
    await d.refuse('data', HttpError);
    free = 100 * MiB; t += 10_000;
    await assert.rejects(d.refuse('data', HttpError), (e) => e.status === 507 && e.body.result === DISK_FULL && e.headers['retry-after'] === '60' && /Nothing was stored/.test(e.message));
    await d.refuse('history', HttpError); // inside the reserve: still taken
    assert.equal(d.warning(), 'disk low');
    free = 10 * MiB; t += 10_000;
    await assert.rejects(d.refuse('history', HttpError), (e) => e.status === 507 && /not even the account's history/.test(e.message));
    assert.equal(d.warning(), 'disk full');
    free = 10_000 * MiB; t += 1000; // freed, but the reading is still cached
    await assert.rejects(d.refuse('history', HttpError));
    t += 5000;
    await d.refuse('data', HttpError);
    assert.equal(d.warning(), null);
    assert.equal(said.length, 3, said.join('\n'));
    assert.match(said[0], /low/); assert.match(said[1], /full/); assert.match(said[2], /room again/);
    assert.deepEqual([d.stats().refusedData, d.stats().refusedHistory], [1, 2]);
  });

  test('an ENOSPC marks the disk full until the next reading; the reserve is at most a tenth of the file system', async () => {
    let t = 0;
    const d = new DiskSpace('/x', { statfs: fakeStatfs(() => 10_000 * MiB), now: () => t, log: () => {} });
    await d.read();
    assert.equal(d.reserve(), 512 * MiB);
    d.sawFull();
    assert.ok(isDiskFull(enospc()) && isDiskFull({ code: 'EDQUOT' }) && !isDiskFull({ code: 'EIO' }));
    await assert.rejects(d.refuse('history', HttpError), (e) => e.status === 507);
    t += 6000;
    await d.refuse('data', HttpError);
    const small = new DiskSpace('/x', { statfs: async () => ({ bsize: 4096, blocks: (1024 * MiB) / 4096, bavail: (200 * MiB) / 4096, files: 0, ffree: 0 }), log: () => {} });
    await small.refuse('data', HttpError); // 200 MiB free of 1 GiB: over a tenth
    assert.equal(small.reserve(), Math.floor(1024 * MiB / 10));
    assert.throws(() => new DiskSpace('/x', { reserveBytes: -1 }), /diskReserveBytes/);
  });
});

describe('a relay on a full disk', () => {
  let root; let free; let running; const restores = [];
  const url = (p) => `http://127.0.0.1:${running.port}/v1/libraries/test/${p}`;
  const put = (p, body) => fetch(url(`records/${p}`), { method: 'PUT', body, headers: { 'if-none-match': '*' } });
  beforeEach(async () => {
    root = await mkdtemp(path.join(tmpdir(), 'colophon-disk-'));
    free = 10_000 * MiB;
  });
  afterEach(async () => {
    while (restores.length) restores.pop()();
    await running?.close(); running = null;
    await rm(root, { recursive: true, force: true });
  });

  test('refuses a data write before reading it, warns, and takes writes again once space is freed', async () => {
    const { token, tokenSha256 } = newToken();
    running = await startRelay({ port: 0, dataDir: root, libraries: { test: { open: true } }, metrics: { tokenSha256 }, disk: { statfs: fakeStatfs(() => free), cacheMs: 0 } });
    assert.equal((await put('ops/a/notes/1.json', 'one')).status, 201);
    free = 100 * MiB;
    const refused = await put('ops/a/notes/2.json', 'two');
    assert.equal(refused.status, 507);
    assert.equal(refused.headers.get('retry-after'), '60');
    assert.equal((await refused.json()).result, DISK_FULL);
    assert.equal((await fetch(url('records/ops/a/notes/2.json'))).status, 404, 'nothing stored');
    assert.equal((await fetch(url('records/ops/a/notes/1.json'))).status, 200, 'reads go on');
    const health = await fetch(`http://127.0.0.1:${running.port}/healthz`);
    assert.equal(health.status, 200, 'a warning, not a failure');
    assert.deepEqual(await health.json(), { ok: true, warnings: ['disk low'] });
    const m = await (await fetch(`http://127.0.0.1:${running.port}/metrics`, { headers: { authorization: `Bearer ${token}` } })).json();
    assert.equal(m.disk.level, 'low');
    assert.equal(m.disk.refusedData, 1);
    free = 10_000 * MiB;
    assert.equal((await put('ops/a/notes/2.json', 'two')).status, 201);
    assert.deepEqual(await (await fetch(`http://127.0.0.1:${running.port}/healthz`)).json(), { ok: true });
  });

  test('an ENOSPC part way answers 507, leaves no staged file, and the index catches up with the files', async () => {
    running = await startRelay({ port: 0, dataDir: root, libraries: { test: { open: true } }, disk: { statfs: fakeStatfs(() => free), cacheMs: 0 } });
    // The record's own file is stored; its change-log line cannot be synced (a full disk).
    const open = fsp.open; let failedOnce = false;
    fsp.open = async (...args) => {
      const handle = await open.apply(fsp, args);
      if (String(args[0]).endsWith('log.jsonl') && !failedOnce) {
        failedOnce = true;
        const sync = handle.sync.bind(handle);
        let first = true;
        handle.sync = async () => { if (first) { first = false; throw enospc(); } return sync(); };
      }
      return handle;
    };
    restores.push(() => { fsp.open = open; });
    const failed = await put('ops/a/notes/1.json', 'one');
    assert.equal(failed.status, 507);
    assert.equal((await failed.json()).result, DISK_FULL);
    assert.equal(failed.headers.get('retry-after'), '60');
    // Full until the next reading: a write meanwhile is refused at once (cacheMs 0 reads again).
    restores.pop()();
    assert.deepEqual(await fsp.readdir(path.join(root, 'test', 'tmp')), [], 'no staged file left');
    assert.equal((await readFile(path.join(root, 'test', 'log.jsonl'), 'utf8')), '', 'the log was cut back');
    // The next write logs what is on disk first: the earlier record is in the index, whole.
    assert.equal((await put('ops/a/notes/2.json', 'two')).status, 201);
    const logged = (await readFile(path.join(root, 'test', 'log.jsonl'), 'utf8')).split('\n').filter(Boolean).map((l) => JSON.parse(l).path);
    assert.deepEqual(logged, ['ops/a/notes/1.json', 'ops/a/notes/2.json']);
    assert.equal(await (await fetch(url('records/ops/a/notes/1.json'))).text(), 'one');
    assert.equal((await put('ops/a/notes/1.json', 'one')).status, 200, 'the same write again is taken as done');
  });
});

describe('a home slot whose files could not all be stored', () => {
  test('stays uncertain until every file its state lists is stored, before the next commit', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'colophon-disk-home-'));
    try {
      await fsp.mkdir(path.join(root, 'tmp'));
      const stored = new Map(); let full = true;
      const slot = { root, name: 's', current: new Map(), async putImmutable(p, body) { if (full) throw enospc(); stored.set(p, body); this.current.set(p, { sha256: 'x' }); } };
      const files = [{ path: 'authority/1.json', bytes: Buffer.from('{}').toString('base64') }];
      const h = Object.create(HomeSlot.prototype);
      Object.assign(h, {
        slot, said: new Map(), key: { memberId: 'm'.repeat(64) }, clock: () => 1, state: 'S0', routes: new Map(), commits: 0,
        stream: { revalidate() {} }, noticeCommit: null,
        wasm: { call: (req) => { assert.equal(req.op, 'objects'); return { files }; } },
      });
      await assert.rejects(h.materialize(files), (e) => e.code === 'ENOSPC');
      assert.equal(h.storeUncertain, true);
      // The next commit is refused while the files still cannot be stored: state stays S0.
      await assert.rejects(h.commit('S1'), (e) => e.code === 'ENOSPC');
      assert.equal(h.state, 'S0');
      full = false;
      await h.commit('S1');
      assert.equal(h.state, 'S1');
      assert.equal(h.storeUncertain, false);
      assert.ok(stored.has('authority/1.json'));
      assert.deepEqual(await fsp.readdir(path.join(root, 'tmp')), []);
    } finally { await rm(root, { recursive: true, force: true }); }
  });
});
