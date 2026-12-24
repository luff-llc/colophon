// Push notices of a waiting key change, against a local stand-in for Apple's push service.
import assert from 'node:assert/strict';
import { generateKeyPairSync, verify } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import http2 from 'node:http2';
import { after, before, test } from 'node:test';
import fixture from './home-stream.fixture.json' with { type: 'json' };
import { pushConfig } from '../push.js';
import { testHome } from './stream-support.js';

const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const apns = { key: privateKey.export({ type: 'pkcs8', format: 'pem' }), keyId: 'ABCDE12345', teamId: 'TEAM123456', topics: ['test.app'] };
const token = 'ab'.repeat(32);
const phone = { kind: 'push', address: `apns:development:test.app:${token}`, reaches: 'Phone' };

let service;
let answers = [];
let received = [];
before(async () => {
  service = http2.createServer();
  service.on('stream', (stream, headers) => {
    let text = '';
    stream.on('data', (chunk) => { text += chunk; });
    stream.on('end', () => {
      received.push({ headers, body: JSON.parse(text) });
      const { status, reason } = answers.shift() ?? { status: 200 };
      stream.respond({ ':status': status });
      stream.end(reason ? JSON.stringify({ reason }) : undefined);
    });
  });
  await new Promise((resolve) => service.listen(0, '127.0.0.1', resolve));
});
after(() => service.close());

const options = { push: { apns }, pushHosts: () => ({ development: `http://127.0.0.1:${service.address().port}` }) };
const home = (name, run) => testHome(fixture, name, async (t) => { answers = []; received = []; await run(t); }, options);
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
  assert.match(body.aps.alert.title, /keys is waiting/);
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

home('notices beyond what a home holds at once wait in its queue and are all sent', async ({ request, signed, slot }) => {
  await register(signed, phone);
  const queue = (await slot()).home.push;
  queue.max = 1;
  const deadline = new Date(fixture.now + 3_600_000).toISOString();
  const all = [1, 2, 3].map((seq) => ({ seq, kind: 'proposal', deadline }));
  queue.lines = async (after) => all.filter((n) => n.seq > after);
  queue.take(all.slice(0, 2));
  assert.equal(queue.waiting.length, 1);
  assert.equal(queue.after, 1, 'the cursor stays before what was not taken');
  queue.take(all.slice(2));
  await queue.run();
  assert.equal(received.length, 3);
  assert.equal(queue.after, 3);
  assert.ok(!queue.behind);
});

home('a notice is sent even when the records of its change could not be written out', async ({ request, signed, slot }) => {
  await register(signed, phone);
  const { home: held } = await slot();
  const write = held.materialize;
  held.materialize = async () => { held.materialize = write; throw new Error('no space left'); };
  await request('/pending', 'POST', JSON.stringify({ objects: [fixture.transition] }));
  await until(() => received.length, 'a push');
});

home('a phone that deleted the app is forgotten', async ({ request, signed, slot }) => {
  await register(signed, phone);
  answers = [{ status: 410, reason: 'Unregistered' }];
  await change(request);
  await until(() => received.length, 'a push');
  await settled(slot, 0);
  assert.deepEqual((await (await signed('/routes')).json()).routes, []);
});

test('push settings are checked before the home starts', () => {
  assert.equal(pushConfig(undefined), null);
  assert.ok(pushConfig({ apns }).topics.has('test.app'));
  for (const bad of [{}, { apns: { ...apns, keyId: 'short' } }, { apns: { ...apns, topics: [] } }, { apns: { ...apns, key: 'no' } }, { apns, other: 1 }]) {
    assert.throws(() => pushConfig(bad));
  }
});
