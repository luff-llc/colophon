// Push notices of a waiting change, against a local stand-in for Apple's push service.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, verify } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import http2 from 'node:http2';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, before, test } from 'node:test';
import fixture from './home-stream.fixture.json' with { type: 'json' };
import { pushConfig } from '../push.js';
import { rawBody, testHome } from './stream-support.js';

const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const apns = { key: privateKey.export({ type: 'pkcs8', format: 'pem' }), keyId: 'ABCDE12345', teamId: 'TEAM123456', topics: ['test.app'] };
const token = 'ab'.repeat(32);
const phone = { kind: 'push', address: `apns:development:test.app:${token}`, reaches: 'Phone' };

let service;
let answers = [];
let hold = null; // while set, the service answers once it resolves
let received = [];
before(async () => {
  service = http2.createServer();
  service.on('stream', (stream, headers) => {
    let text = '';
    stream.on('data', (chunk) => { text += chunk; });
    stream.on('error', () => {});
    stream.on('end', async () => {
      received.push({ headers, body: JSON.parse(text) });
      await hold;
      if (stream.destroyed) return;
      const { status, reason } = answers.shift() ?? { status: 200 };
      stream.respond({ ':status': status });
      stream.end(reason ? JSON.stringify({ reason }) : undefined);
    });
  });
  await new Promise((resolve) => service.listen(0, '127.0.0.1', resolve));
});
after(() => service.close());

const options = { push: { apns }, pushHosts: { get development() { return `http://127.0.0.1:${service.address().port}`; } } };
const home = (name, run) => testHome(fixture, name, async (t) => { answers = []; received = []; hold = null; await run(t); }, options);
const register = async (signed, body) => {
  const response = await signed('/routes', 'POST', JSON.stringify(body), { signer: 'member' });
  assert.equal(response.status, 201, await response.clone().text());
  return (await response.json()).id;
};
const change = async (request, envelope = fixture.transition) =>
  assert.equal((await request('/pending', 'POST', JSON.stringify({ objects: [envelope] }))).status, 200);
async function until(check, what) {
  for (let i = 0; i < 400; i += 1) { if (await check()) return; await new Promise((r) => setTimeout(r, 5)); }
  assert.fail(`never: ${what}`);
}
const settled = async (slot, waiting) => {
  const queue = (await slot()).home.push;
  await until(() => !queue.running && queue.waiting.length === waiting, `${waiting} waiting`);
  return queue;
};

home('a waiting key change reaches the registered phone, and tells the push service nothing about the library', async ({ request, signed, slot }) => {
  await register(signed, phone);
  await register(signed, { ...phone, address: `apns:development:another.app:${token}`, reaches: 'Other' });
  await register(signed, { kind: 'push', address: 'some-other-service', reaches: 'Tablet' });
  await change(request);
  await until(() => received.length, 'a push');
  await settled(slot, 0);
  assert.equal(received.length, 1);
  const [{ headers, body }] = received;
  assert.equal(headers[':path'], `/3/device/${token}`);
  assert.equal(headers['apns-topic'], 'test.app');
  assert.equal(headers['apns-push-type'], 'alert');
  assert.equal(Number(headers['apns-expiration']), (fixture.now + 3_600_000) / 1000);
  const [head, claims, signature] = headers.authorization.slice('bearer '.length).split('.');
  assert.ok(verify('sha256', Buffer.from(`${head}.${claims}`), { key: publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url')));
  assert.deepEqual(body.colophon, { notice: 'transition' });
  assert.deepEqual(body.aps.alert, { title: 'A change to your library is waiting', body: 'Open the app to see it.' });
  assert.equal(headers['apns-collapse-id'], createHash('sha256').update(rawBody(fixture.transition)).digest('hex'), 'the change itself');
  assert.ok(!JSON.stringify([headers, body]).includes(fixture.account));
  // The same change sent again is no new notice.
  await change(request);
  await settled(slot, 0);
  assert.equal(received.length, 1);
});

home('a push the service could not take is sent later, once, across a restart', async ({ request, signed, slot, advance, restart, files }) => {
  await register(signed, phone);
  answers = [{ status: 503, reason: 'ServiceUnavailable' }];
  await change(request);
  await until(() => received.length, 'the first try');
  await settled(slot, 1);
  await restart();
  const queue = (await slot()).home.push;
  await queue.run();
  assert.equal(received.length, 1, 'it waits before trying again');
  advance(14 * 60_000);
  await queue.run();
  assert.equal(received.length, 1, 'Apple asks for a quarter of an hour');
  advance(2 * 60_000);
  await queue.run();
  assert.equal(received.length, 2);
  assert.deepEqual(JSON.parse(await readFile(files('push.json'), 'utf8')), { after: 1, waiting: [] });
});

home('a notice whose deadline passed is not sent', async ({ request, signed, slot, advance }) => {
  await register(signed, phone);
  answers = [{ status: 500 }];
  await change(request);
  await until(() => received.length, 'the first try');
  const queue = await settled(slot, 1);
  advance(4_000_000);
  await queue.run();
  assert.equal(received.length, 1);
  assert.equal(queue.waiting.length, 0);
});

home('a refused provider token is kept for 20 minutes, then replaced', async ({ request, signed, slot, advance }) => {
  await register(signed, phone);
  answers = [{ status: 403, reason: 'InvalidProviderToken' }];
  await change(request);
  await until(() => received.length, 'the first try');
  const queue = await settled(slot, 1);
  const first = received[0].headers.authorization;
  assert.equal(`bearer ${queue.sender.bearer()}`, first);
  advance(19 * 60_000);
  await queue.run();
  assert.equal(received.length, 1);
  advance(2 * 60_000);
  await queue.run();
  assert.equal(received.length, 2);
  assert.notEqual(received[1].headers.authorization, first);
});

home('only a key Apple may take later is tried again', async ({ request, signed, slot }) => {
  await register(signed, phone);
  answers = [{ status: 403, reason: 'Forbidden' }];
  await change(request);
  await until(() => received.length, 'the first try');
  await settled(slot, 0);
  assert.equal((await slot()).home.routes.size, 1, 'the address itself is fine');
});

const line = (seq, routes, kind = 'proposal') => JSON.stringify({ seq, account: fixture.account, object: String(seq).padStart(64, '0'),
  kind, issued: new Date(fixture.now).toISOString(), deadline: new Date(fixture.now + 3_600_000).toISOString(), routes }) + '\n';

home('notices beyond what a home holds at once wait in its queue file and are all sent, in order', async ({ signed, slot, files }) => {
  const id = await register(signed, phone);
  const queue = (await slot()).home.push;
  queue.max = 1;
  answers = [{ status: 500 }];
  await writeFile(files('notices.jsonl'), [1, 2, 3].map((seq) => line(seq, [id])).join(''));
  queue.wake();
  await settled(slot, 1);
  assert.equal(queue.after, 1, 'the cursor stays before what was not taken');
  assert.equal(received.length, 1);
  queue.waiting[0].at = 0;
  await queue.run();
  assert.deepEqual(received.map(({ headers }) => Number(headers['apns-collapse-id'])), [1, 1, 2, 3]);
  assert.equal(queue.after, 3);
});

home('a queue file that could not be read once is read again', async ({ request, signed, slot }) => {
  await register(signed, phone);
  const { home: held } = await slot();
  const read = held.queuedNotices;
  held.queuedNotices = async () => { throw new Error('read failed'); };
  await change(request);
  await until(() => !held.push.running, 'the failed pass ends');
  assert.equal(received.length, 0);
  held.queuedNotices = read;
  await held.tick();
  await until(() => received.length, 'a push');
});

home('a notice whose queue append failed after its commit is still sent, with the next one', async ({ request, signed, slot }) => {
  await register(signed, phone);
  const { home: held } = await slot();
  const flush = held.flushNotices;
  held.flushNotices = async function () {
    if (this.noticeCommit) { this.flushNotices = flush; throw new Error('sync failed'); }
    return flush.call(this);
  };
  assert.equal((await request('/pending', 'POST', JSON.stringify({ objects: [fixture.transition] }))).status, 500);
  assert.equal(received.length, 0);
  // The next commit finishes the append of the first and queues its own (a suspend, which is not pushed).
  const seq = fixture.asOf.seq + 1;
  const next = await request('/authority', 'POST', JSON.stringify({ from: seq, entries: [fixture.suspend], receipts: [] }));
  assert.equal(next.status, 200, await next.text());
  await until(() => received.length, 'the first notice');
  const queue = await settled(slot, 0);
  assert.equal(received.length, 1);
  assert.equal(received[0].body.colophon.notice, 'transition');
  assert.equal(queue.after, 2);
});

home('a notice is sent even when the records of its change could not be written out', async ({ request, signed, slot }) => {
  await register(signed, phone);
  const { home: held } = await slot();
  const write = held.materialize;
  held.materialize = async () => { held.materialize = write; throw new Error('no space left'); };
  await request('/pending', 'POST', JSON.stringify({ objects: [fixture.transition] }));
  await until(() => received.length, 'a push');
});

home('a notice goes only to routes registered when it was queued and still registered', async ({ request, signed, slot, files, advance }) => {
  const gone = await register(signed, { ...phone, address: `apns:development:test.app:${'cd'.repeat(32)}` });
  await register(signed, phone);
  const { home: held } = await slot();
  const read = held.queuedNotices;
  held.queuedNotices = async () => { throw new Error('read failed'); };
  await change(request);
  await until(() => !held.push.running, 'the failed pass ends');
  assert.equal((await signed(`/routes/${gone}`, 'DELETE', undefined, { signer: 'member' })).status, 204);
  await register(signed, { ...phone, address: `apns:development:test.app:${'ef'.repeat(32)}` });
  held.queuedNotices = read;
  await held.push.run();
  assert.deepEqual(received.map(({ headers }) => headers[':path']), [`/3/device/${token}`]);
});

home('a veto that one home admitted is not announced', async ({ request, signed, slot, advance }) => {
  const seq = fixture.asOf.seq + 1;
  await register(signed, phone);
  await change(request);
  await until(() => received.length, 'the transition');
  advance();
  assert.equal((await request('/authority', 'POST', JSON.stringify({ from: seq, entries: [fixture.suspend], receipts: [] }))).status, 200);
  await change(request, fixture.veto);
  await until(async () => (await settled(slot, 0)).after === 3, 'all three notices taken');
  assert.equal(received.length, 1);
});

home('at most 16 sends are under way at once', async ({ signed, slot, files }) => {
  const id = await register(signed, phone);
  const queue = (await slot()).home.push;
  let release;
  hold = new Promise((resolve) => { release = resolve; });
  await writeFile(files('notices.jsonl'), Array.from({ length: 40 }, (_, i) => line(i + 1, [id])).join(''));
  queue.wake();
  await until(() => received.length === 16, 'sixteen sends');
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(received.length, 16);
  release();
  await settled(slot, 0);
  assert.equal(received.length, 40);
});

home('a stop cuts a send short and the notice is sent after the restart', async ({ request, signed, slot, restart }) => {
  await register(signed, phone);
  hold = new Promise(() => {});
  await change(request);
  await until(() => received.length, 'the first try');
  const began = Date.now();
  await restart();
  assert.ok(Date.now() - began < 5000, 'the stop does not wait for the push service');
  hold = null;
  await (await slot()).home.push.run();
  assert.equal(received.length, 2);
  await settled(slot, 0);
});

home('a phone that deleted the app is forgotten', async ({ request, signed, slot }) => {
  await register(signed, phone);
  answers = [{ status: 410, reason: 'Unregistered' }];
  await change(request);
  await until(() => received.length, 'a push');
  await settled(slot, 0);
  assert.deepEqual((await (await signed('/routes')).json()).routes, []);
});

home('the base names the apps a home can push to', async ({ signed }) => {
  assert.deepEqual((await (await signed('')).json()).push, { apns: ['test.app'] });
});

home('a released home sends and writes nothing more', async ({ request, signed, slot, files }) => {
  await register(signed, phone);
  hold = new Promise(() => {});
  await change(request);
  await until(() => received.length, 'the first try');
  const held = await slot();
  const before = await readFile(files('push.json'), 'utf8');
  held.released = true;
  held.home.stop();
  await until(() => !held.home.push.running, 'the pass ends');
  held.home.push.wake();
  assert.equal(held.home.push.running, null);
  assert.equal(await readFile(files('push.json'), 'utf8'), before);
});

test('push settings are checked before the home starts', () => {
  assert.equal(pushConfig(undefined), null);
  assert.ok(pushConfig({ apns }).topics.has('test.app'));
  for (const bad of [{}, { apns: { ...apns, keyId: 'short' } }, { apns: { ...apns, topics: [] } }, { apns: { ...apns, key: 'no' } }, { apns, other: 1 }]) {
    assert.throws(() => pushConfig(bad));
  }
});

test('the server reads the key from the file its settings name, and never prints it', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'colophon-push-'));
  try {
    const start = async (settings, key) => {
      await writeFile(path.join(dir, 'key.p8'), key);
      await writeFile(path.join(dir, 'config.json'), JSON.stringify({ push: { apns: settings } }));
      return spawnSync(process.execPath, [fileURLToPath(new URL('../server.js', import.meta.url)), '--config', path.join(dir, 'config.json')], { encoding: 'utf8' });
    };
    const { key, ...ids } = apns;
    const keyFile = path.join(dir, 'key.p8');
    // Past the key: with no slot configured the server then stops.
    assert.match((await start({ ...ids, keyFile }, key)).stderr, /No library slots configured/);
    assert.match((await start(apns, key)).stderr, /push\.apns needs keyFile/);
    const damaged = await start({ ...ids, keyFile }, 'SECRET-TEXT');
    assert.equal(damaged.status, 2);
    assert.match(damaged.stderr, /not a \.p8 signing key/);
    assert.ok(!(damaged.stderr + damaged.stdout).includes('SECRET-TEXT'));
  } finally { await rm(dir, { recursive: true, force: true }); }
});

home('a device whose access expired is no longer told', async ({ request, signed, slot, advance }) => {
  await register(signed, phone);
  answers = [{ status: 503 }];
  await change(request);
  await until(() => received.length, 'the first try');
  const queue = await settled(slot, 1);
  const ends = Date.parse(JSON.parse(rawBody(fixture.entries[3])).terms.expires);
  queue.waiting[0].deadline = new Date(ends + 3_600_000).toISOString();
  advance(ends - fixture.now + 1000);
  await queue.run();
  await settled(slot, 0);
  assert.equal(received.length, 1);
  assert.equal((await slot()).home.routes.size, 0);
});
