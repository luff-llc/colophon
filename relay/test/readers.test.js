// Who follows a library, as a home notes it (relay/readers.js): the header that says it keeps
// readers, a row per key and app from accepted calls only, a reader that gets no further, who may
// list them, and what survives a restart. Synthetic account (see stream-support.js): `a` and `b`
// are agents, `controller` a key of the library.
import assert from 'node:assert/strict';
import { readFile, stat, writeFile } from 'node:fs/promises';
import http from 'node:http';
import { test } from 'node:test';
import { Readers } from '../readers.js';
import v2 from './home-stream-v2.fixture.json' with { type: 'json' };
import v1 from './home-stream.fixture.json' with { type: 'json' };
import { rawBody, sha, testHome } from './stream-support.js';

const APP = { 'colophon-reads': '1; Notes/2.1' };
/** The place one entry before the newest, as a call names it. */
const earlier = { seq: v2.asOf.seq - 1, digest: sha(rawBody(v2.entries[v2.asOf.seq - 2])) };
const saved = async (files) => JSON.parse(await readFile(files('readers.json'), 'utf8').catch(() => 'null'));

testHome(v1, 'a home keeps readers: its header, the list, and who may ask', async ({ request, signed, now }) => {
  const head = await request('/head');
  assert.match(head.headers.get('colophon-reads'), /^[1-9][0-9]*$/);
  const listed = async () => {
    const r = await signed('/readers', 'GET', undefined, {}, APP);
    assert.equal(r.status, 200, await r.clone().text());
    return r.json();
  };
  const first = await listed();
  assert.equal(first.since, now());
  // The caller sees itself: its own call is noted before it is answered.
  assert.deepEqual(first.readers, [{ signer: `controller:${v1.controller.id}`, app: 'Notes', version: '2.1', reads: 1, seq: v1.asOf.seq, at: now() }]);

  assert.equal((await request('/readers')).status, 401);
  assert.equal((await signed('/readers', 'POST')).status, 405);
  assert.equal((await signed('/readers/x')).status, 404);
  assert.equal((await signed('/readers?a=1')).status, 400);
  // Refusals carry the header too.
  assert.equal((await request('/changes')).headers.get('colophon-reads'), head.headers.get('colophon-reads'));
  assert.equal((await listed()).readers.length, 1);
});

testHome(v2, 'accepted calls are noted by key and app; an agent may not list them', async ({ signed, slot, now, advance }) => {
  const { home } = await slot();
  assert.deepEqual(home.readers.list().readers, []);
  assert.equal((await signed('/changes', 'GET', undefined, { signer: 'a' }, APP)).status, 200);
  const row = { signer: `member:${v2.a.id}`, app: 'Notes', version: '2.1', reads: 1, seq: v2.asOf.seq, at: now() };
  assert.deepEqual(home.readers.list().readers, [row]);

  const refused = await signed('/readers', 'GET', undefined, { signer: 'a' }, APP);
  assert.equal(refused.status, 403);
  assert.equal('readers' in await refused.json(), false);

  // Another app under the same key, and one that says nothing, are rows of their own.
  advance();
  assert.equal((await signed('/changes', 'GET', undefined, { signer: 'a' }, { 'colophon-reads': '1; Books/1.0' })).status, 200);
  assert.equal((await signed('/changes', 'GET', undefined, { signer: 'b' })).status, 200);
  assert.deepEqual(home.readers.list().readers.map((r) => [r.signer, r.app, r.reads]), [
    [row.signer, 'Notes', 1], [row.signer, 'Books', 1], [`member:${v2.b.id}`, '', 0],
  ]);
});

testHome(v2, 'a call that follows nothing is noted only when it says what its app reads', async ({ signed, call, request, slot }) => {
  const { home } = await slot();
  const ticket = async (headers) => request('/stream/ticket', 'POST', undefined, await call('POST', '/stream/ticket', '', { signer: 'a' }), headers);
  assert.equal((await ticket({})).status, 200);
  assert.deepEqual(home.readers.list().readers, []);
  assert.equal((await ticket(APP)).status, 200);
  assert.deepEqual(home.readers.list().readers.map((r) => r.app), ['Notes']);
  assert.equal((await signed('/changes', 'GET', undefined, { signer: 'a' })).status, 200);
  assert.deepEqual(home.readers.list().readers.map((r) => r.app), ['Notes', '']);
});

testHome(v2, 'a refused, unsigned or repeated call notes nothing', async ({ request, call, slot }) => {
  const { home } = await slot();
  assert.equal((await request('/changes', 'GET', undefined, undefined, APP)).status, 401);
  // A call for another path, and one for another home.
  assert.equal((await request('/changes', 'GET', undefined, await call('GET', '/head', '', { signer: 'a' }), APP)).status, 403);
  assert.equal((await request('/changes', 'GET', undefined, await call('GET', '/changes', '', { signer: 'a', audience: 'https://other.example/v1/libraries/home' }), APP)).status, 403);
  assert.deepEqual(home.readers.list().readers, []);
  const once = await call('GET', '/changes', '', { signer: 'a' });
  assert.equal((await request('/changes', 'GET', undefined, once, APP)).status, 200);
  assert.equal((await request('/changes', 'GET', undefined, once, { 'colophon-reads': '1; Again/1' })).status, 403);
  assert.deepEqual(home.readers.list().readers.map((r) => r.app), ['Notes']);
});

testHome(v2, 'a member that keeps calling from an earlier place is behind since the first such call', async ({ signed, slot, now, advance }) => {
  const ask = async (asOf) => {
    const r = await signed('/changes', 'GET', undefined, { signer: 'a', asOf }, APP);
    assert.equal(r.status, 200, await r.clone().text());
    return (await slot()).home.readers.list().readers.find((x) => x.signer === `member:${v2.a.id}`);
  };
  const start = now();
  assert.deepEqual(await ask(earlier).then((r) => [r.seq, r.behindSince]), [earlier.seq, start]);
  advance(60_000);
  assert.deepEqual(await ask(earlier).then((r) => [r.at, r.behindSince]), [start + 60_000, start]);
  // An open connection doesn't stand for a call of one that is behind.
  (await slot()).home.readers.seen([{ signer: `member:${v2.a.id}`, app: 'Notes', at: now() + 1 }]);
  assert.equal((await slot()).home.readers.row(`member:${v2.a.id}`, 'Notes').at, now());
  assert.equal((await ask(v2.asOf)).behindSince, undefined);
});

testHome(v2, 'the list survives a restart; a damaged one begins again and says so', async ({ signed, slot, files, restart, now, advance }) => {
  const since = now();
  assert.equal((await signed('/changes', 'GET', undefined, { signer: 'a' }, APP)).status, 200);
  await (await slot()).home.readers.saving; // news is written at once
  assert.equal((await saved(files)).readers[0].at, since);
  const { mtimeMs } = await stat(files('readers.json'));
  advance(1000);
  assert.equal((await signed('/changes', 'GET', undefined, { signer: 'a' }, APP)).status, 200);
  await (await slot()).home.readers.saving;
  assert.equal((await stat(files('readers.json'))).mtimeMs, mtimeMs, 'a poll with no news was written');

  await restart(); // a close writes what waited
  assert.deepEqual((await slot()).home.readers.list(), { since, readers: [
    { signer: `member:${v2.a.id}`, app: 'Notes', version: '2.1', reads: 1, seq: v2.asOf.seq, at: since + 1000 },
  ] });

  await writeFile(files('readers.json'), '{');
  await restart();
  assert.deepEqual((await slot()).home.readers.list(), { since: now(), readers: [] });
});

testHome(v2, 'an open connection keeps an up to date reader seen', async ({ open, signed, slot, now, advance }) => {
  const { home } = await slot();
  const row = () => home.readers.row(`member:${v2.a.id}`, '');
  // The connection says nothing of its app here, so it only keeps a row that is there.
  assert.equal((await signed('/changes', 'GET', undefined, { signer: 'a' })).status, 200);
  const client = await open('a');
  assert.equal(row().at, now());
  await signedHead(home);
  advance(120_000);
  await client.settle();
  home.stream.pingAll();
  assert.ok(row().at > now() - 5_000, 'the connection was not seen');
});
/** The home's own head, produced as a read of it does, so it knows what "up to date" is. */
async function signedHead(home) {
  await home.lock(() => home.settleForRead());
  home.lastHead = await home.ownHeadMark();
  assert.equal(home.lastHead.seq, v2.asOf.seq);
}

testHome(v2, 'a list that cannot be written never fails the call', async ({ signed, slot }) => {
  const { home } = await slot();
  const write = home.writeJson.bind(home);
  let failed = 0;
  home.writeJson = async (name, value) => {
    if (name !== 'readers.json') return write(name, value);
    failed += 1;
    throw new Error('disk full');
  };
  assert.equal((await signed('/changes', 'GET', undefined, { signer: 'a' }, APP)).status, 200);
  await home.readers.saving;
  assert.equal(failed, 1);
  assert.equal(home.readers.changed, true, 'what was not written is still owed');
  home.writeJson = write;
});

test('writes: one at a time, news during one goes with the next, the time alone waits', async () => {
  let now = 1_000_000;
  const writes = []; const finish = [];
  const home = {
    clock: () => now, note() {}, slot: {}, readOptionalJson: async () => null,
    wasm: { call: ({ readers, reader }) => ({ readers: [...readers.filter((r) => r.app !== reader.app), reader] }) },
    writeJson: (_, value) => { writes.push(value.readers.map((r) => r.app)); return new Promise((done) => { finish.push(done); }); },
  };
  const readers = new Readers(home);
  await readers.open();
  const note = (app) => readers.note({ reader: { signer: 's', app, seq: 1, at: now }, head: 1 });
  note('A'); note('B'); note('C');
  assert.deepEqual(writes, [['A']]);
  finish.shift()();
  await new Promise(setImmediate);
  assert.deepEqual(writes.at(-1), ['A', 'B', 'C']);
  assert.equal(writes.length, 2);
  finish.shift()();
  await readers.saving;
  now += 60_000; note('A');
  assert.equal(writes.length, 2);
  now += 5 * 60_000; note('A');
  assert.equal(writes.length, 3);
  finish.shift()();
  await readers.saving;
  // A released slot's directory may already be another library's.
  home.slot.released = true;
  note('D');
  await readers.flush();
  assert.equal(writes.length, 3);
});

testHome(v2, 'a preflight answer says the header may be sent', async ({ host }) => {
  const r = await new Promise((resolve, reject) => {
    http.request(`http://${host()}/v1/libraries/home/changes`, { method: 'OPTIONS' }, (res) => { res.resume(); resolve(res); }).on('error', reject).end();
  });
  assert.equal(r.statusCode, 204);
  assert.match(r.headers['colophon-reads'], /^[1-9]/);
});
