// Push notices to browsers (Web Push), against a local stand-in for the browsers' push services.
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, before, test } from 'node:test';
import fixture from './home-stream.fixture.json' with { type: 'json' };
import { pushConfig, pushAddress, PushSender } from '../push.js';
import { sha, rawBody, signBody, stamp, testHome } from './stream-support.js';

const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const web = { key: privateKey.export({ type: 'pkcs8', format: 'pem' }), contact: 'mailto:home@example.org' };
const browser = { kind: 'push', address: 'web:https://fcm.googleapis.com/fcm/send/abc:DEF-1?x=1', reaches: 'reader.example.org' };

let service;
let answers = [];
let received = [];
let hold = null;
let refuse = null;
before(async () => {
  service = http.createServer((request, response) => {
    let bytes = 0;
    request.on('data', (chunk) => { bytes += chunk.length; });
    request.on('end', async () => {
      received.push({ method: request.method, url: request.url, headers: request.headers, bytes });
      await hold;
      const { status, headers, body, drop } = refuse?.(request.url) ? { status: 403 } : answers.shift() ?? { status: 201 };
      if (drop) { request.socket.destroy(); return; }
      response.writeHead(status, headers);
      response.end(body);
    });
  });
  await new Promise((resolve) => service.listen(0, '127.0.0.1', resolve));
});
after(() => { service.closeAllConnections?.(); service.close(); });

const origin = () => `http://127.0.0.1:${service.address().port}`;
const options = { push: { web }, pushHosts: { get web() { return origin(); } } };
const home = (name, run, more = options) => testHome(fixture, name, async (t) => { answers = []; received = []; hold = null; refuse = null; await run(t); }, more);
const register = async (signed, body = browser) => {
  const response = await signed('/routes', 'POST', JSON.stringify(body), { signer: 'member' });
  assert.equal(response.status, 201, await response.clone().text());
  return (await response.json()).id;
};
const change = async (request) =>
  assert.equal((await request('/pending', 'POST', JSON.stringify({ objects: [fixture.transition] }))).status, 200);
async function until(check, what) {
  for (let i = 0; i < 400; i += 1) { if (await check()) return; await new Promise((r) => setTimeout(r, 5)); }
  assert.fail(`never: ${what}`);
}
const settled = async (slot, waiting) => {
  const queue = (await slot()).home.push;
  await until(() => !queue.running && queue.waiting.length === waiting, `${waiting} waiting`);
  return queue;
};

home('a waiting change reaches a registered browser with no content, signed with the key the home names', async ({ request, signed, slot }) => {
  const { push } = await (await signed('')).json();
  assert.deepEqual(Object.keys(push), ['web', 'services']);
  await register(signed);
  await change(request);
  await until(() => received.length, 'a push');
  await settled(slot, 0);
  assert.equal(received.length, 1);
  const [{ method, url, headers, bytes }] = received;
  assert.deepEqual([method, url, headers.host, bytes], ['POST', '/fcm/send/abc:DEF-1?x=1', 'fcm.googleapis.com', 0]);
  assert.deepEqual([headers.ttl, headers.urgency], ['3600', 'high']);
  const digest = sha(rawBody(fixture.transition));
  assert.match(headers.topic, /^[A-Za-z0-9_-]{32}$/);
  assert.notEqual(headers.topic, Buffer.from(digest, 'hex').toString('base64url').slice(0, 32), 'the digest stays here');
  const [, jwt, k] = /^vapid t=([^,]+), k=(.+)$/.exec(headers.authorization);
  assert.equal(k, push.web, 'the key a browser subscribes with');
  const point = Buffer.from(k, 'base64url');
  assert.deepEqual([point.length, point[0]], [65, 4]);
  const key = createPublicKey({ format: 'jwk', key: { kty: 'EC', crv: 'P-256', x: point.subarray(1, 33).toString('base64url'), y: point.subarray(33).toString('base64url') } });
  const [head, claims, signature] = jwt.split('.');
  assert.ok(verify('sha256', Buffer.from(`${head}.${claims}`), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url')));
  const read = (part) => JSON.parse(Buffer.from(part, 'base64url'));
  assert.equal(read(head).alg, 'ES256');
  const { aud, sub, exp } = read(claims);
  assert.deepEqual([aud, sub], ['https://fcm.googleapis.com', web.contact]);
  assert.ok(exp * 1000 > fixture.now && exp * 1000 < fixture.now + 24 * 3_600_000);
  assert.ok(!JSON.stringify(received).includes(fixture.account));
});

test('only an address at a push service is sent to, whatever a member registers', () => {
  const sender = (services) => new PushSender(pushConfig({ web: { ...web, services } }), {});
  const can = (url, services) => sender(services).can(pushAddress(`web:${url}`));
  for (const url of ['https://fcm.googleapis.com/fcm/send/a', 'https://updates.push.services.mozilla.com/wpush/v2/a', 'https://web.push.apple.com/a',
    'https://fcm.googleapis.com/wp/a', 'https://wns2-par02p.notify.windows.com/w/?token=a', 'https://FCM.googleapis.com:443/fcm/send/a']) assert.ok(can(url), url);
  for (const url of ['https://fcm.googleapis.com/v1/projects/a', 'https://fcm.googleapis.com/wp/../v1/a', 'https://api.push.apple.com/a', 'http://fcm.googleapis.com/fcm/send/a', 'https://fcm.googleapis.com:8443/fcm/send/a', 'https://me@fcm.googleapis.com/fcm/send/a', 'https://fcm.googleapis.com/fcm/send/a#b',
    'https://fcm.googleapis.com@evil.example/a', 'https://evil.example/fcm.googleapis.com', 'https://fcm.googleapis.com.evil.example/a', 'https://evilnotify.windows.com/a',
    'https://notify.windows.com/a', 'https://a.fcm.googleapis.com/a', 'https://127.0.0.1/a', 'https://[::1]/a', 'https://localhost/a', 'https://push.example.org/a', 'nonsense']) assert.ok(!can(url), url);
  assert.ok(can('https://push.example.org/a', ['push.example.org']), 'the operator adds a service');
  assert.ok(!can('https://other.example.org/a', ['push.example.org']));
});

home('a route the home may not send to is kept and nothing is requested', async ({ request, signed, slot }) => {
  const kept = await register(signed, { ...browser, address: 'web:https://internal.example.org/hook' });
  await register(signed);
  await change(request);
  await until(() => received.length, 'a push');
  await settled(slot, 0);
  assert.deepEqual(received.map((r) => r.headers.host), ['fcm.googleapis.com']);
  assert.ok((await slot()).home.routes.has(kept));
});

home('a redirect is not followed', async ({ request, signed, slot }) => {
  await register(signed);
  answers = [{ status: 307, headers: { location: `${origin()}/elsewhere` } }];
  await change(request);
  await until(() => received.length, 'a push');
  await settled(slot, 0);
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(received.length, 1);
  assert.equal((await slot()).home.routes.size, 1);
});

home('a browser that unsubscribed is forgotten', async ({ request, signed, slot }) => {
  await register(signed);
  await register(signed, { ...browser, address: 'web:https://web.push.apple.com/gone' });
  answers = [{ status: 410 }, { status: 404 }];
  await change(request);
  await until(() => received.length === 2, 'both pushes');
  await settled(slot, 0);
  await until(async () => (await slot()).home.routes.size === 0, 'both routes dropped');
});

home('a busy service is asked again when it says, within an hour, and what it wrote is not logged', async ({ request, signed, slot, advance }) => {
  await register(signed);
  answers = [{ status: 429, headers: { 'retry-after': '600' }, body: `slow down ${browser.address}` },
    { status: 503, headers: { 'retry-after': '999999' }, body: 'x'.repeat(100_000) }];
  const held = (await slot()).home;
  const said = [];
  const note = held.note;
  held.note = function (...args) { said.push(args.join(' ')); return note.apply(this, args); };
  await change(request);
  await until(() => received.length, 'the first try');
  const queue = await settled(slot, 1);
  assert.equal(queue.waiting[0].at, fixture.now + 600_000);
  advance(600_000);
  await queue.run();
  assert.equal(received.length, 2);
  assert.equal(queue.waiting[0].at, fixture.now + 600_000 + 3_600_000);
  assert.ok(said.some((line) => line.includes('answered 429')));
  assert.ok(!said.join().includes('abc:DEF-1'));
});

home('a service that fails without saying for how long is asked after 5 seconds, then 30', async ({ request, signed, slot, advance }) => {
  await register(signed);
  answers = [{ status: 503 }, { drop: true }];
  await change(request);
  await until(() => received.length, 'the first try');
  const queue = await settled(slot, 1);
  assert.equal(queue.waiting[0].at, fixture.now + 5000);
  advance(5000);
  await queue.run();
  assert.equal(received.length, 2);
  assert.equal(queue.waiting[0].at, fixture.now + 35_000);
});

const object = (n) => String(n).padStart(64, '0');
const line = (seq, routes, hours = 1) => JSON.stringify({ seq, account: fixture.account, object: object(seq), kind: 'proposal',
  issued: new Date(fixture.now).toISOString(), deadline: new Date(fixture.now + hours * 3_600_000).toISOString(), routes }) + '\n';
const second = { ...browser, address: 'web:https://fcm.googleapis.com/fcm/send/second' };

home('changes that come together are one push to a browser, and the next follows a minute later', async ({ signed, slot, files, advance }) => {
  const ids = [await register(signed), await register(signed, second)];
  const queue = (await slot()).home.push;
  await writeFile(files('notices.jsonl'), line(1, ids) + line(2, ids, 5));
  queue.wake();
  await settled(slot, 0);
  assert.deepEqual(received.map((r) => [r.url, r.headers.ttl]).sort(), [['/fcm/send/abc:DEF-1?x=1', '18000'], ['/fcm/send/second', '18000']]);
  await writeFile(files('notices.jsonl'), line(1, ids) + line(2, ids, 5) + line(3, ids));
  queue.wake();
  await settled(slot, 2);
  assert.equal(received.length, 2);
  advance(60_000);
  await queue.run();
  await settled(slot, 0);
  assert.equal(received.length, 4);
});

home('a notice is given up after five refusals of the home\'s key, and the only route of a service is kept', async ({ signed, slot, files, advance }) => {
  const id = await register(signed);
  const queue = (await slot()).home.push;
  answers = Array.from({ length: 9 }, () => ({ status: 403 }));
  await writeFile(files('notices.jsonl'), line(1, [id], 48));
  queue.wake();
  await until(() => received.length, 'the first try');
  await settled(slot, 1);
  for (const minutes of [20, 60, 180]) {
    const tries = received.length;
    advance((minutes - 1) * 60_000);
    await queue.run();
    assert.equal(received.length, tries);
    advance(60_000);
    await queue.run();
    assert.equal(received.length, tries + 1);
  }
  advance(540 * 60_000);
  await queue.run();
  await settled(slot, 0);
  assert.equal(received.length, 5);
  assert.ok((await slot()).home.routes.has(id));
});

home('a route the service refuses while it takes another\'s is dropped after five times, also across a restart', async ({ signed, slot, files, advance, restart }) => {
  const [bad, good] = [await register(signed), await register(signed, second)];
  let text = '';
  for (let seq = 1; seq <= 5; seq += 1) {
    if (seq === 3) await restart();
    const queue = (await slot()).home.push;
    assert.ok((await slot()).home.routes.has(bad), `kept before refusal ${seq}`);
    queue.waiting = []; // each refusal is of a notice of its own
    text += line(seq, [bad, good], 48);
    refuse = (url) => url.includes('abc');
    await writeFile(files('notices.jsonl'), text);
    queue.wake();
    await until(() => received.length === 2 * seq, `both pushes of ${seq}`);
    await until(() => !queue.running, 'the pass ends');
    advance(60_000);
  }
  assert.deepEqual([...(await slot()).home.routes.keys()], [good]);
  assert.equal((await slot()).home.push.waiting.length, 0);
});

/** A member whose access ended is told nothing more: here `end` ends it after a push had to wait. */
const ended = (name, end) => home(name, async (t) => {
  await register(t.signed);
  answers = [{ status: 503 }];
  await change(t.request);
  await until(() => received.length, 'the first try');
  const queue = await settled(t.slot, 1);
  await end(t);
  t.advance(10_000);
  await queue.run();
  await settled(t.slot, 0);
  assert.equal(received.length, 1);
  assert.equal((await t.slot()).home.routes.size, 0);
});
ended('a removed member is no longer told', async ({ request, advance }) => {
  advance();
  const entry = await signBody({ protocol: 'colophon/authority/5', kind: 'revoke', seq: fixture.asOf.seq + 1, previous: fixture.asOf.digest,
    issued: stamp(fixture.now + 1000), by: fixture.controller.id, member: fixture.member.id, kept: [], heads: [], epochs: [{ namespace: 'notes', epoch: 2, seals: {} }] }, fixture.controller.key);
  const response = await request('/authority', 'POST', JSON.stringify({ from: fixture.asOf.seq + 1, entries: [entry], receipts: [] }));
  assert.equal(response.status, 200, await response.text());
});
ended('a member whose access expired is no longer told, though nothing was committed since', async ({ slot, advance }) => {
  const ends = Date.parse(JSON.parse(rawBody(fixture.entries[3])).terms.expires);
  (await slot()).home.push.waiting[0].deadline = new Date(ends + 3_600_000).toISOString();
  advance(ends - fixture.now);
});

ended('a millisecond after its access ends a member is no longer told', async ({ slot, advance }) => {
  const ends = Date.parse(JSON.parse(rawBody(fixture.entries[3])).terms.expires);
  (await slot()).home.push.waiting[0].deadline = new Date(ends + 3_600_000).toISOString();
  advance(ends - fixture.now - 10_000 + 1);
});
home('nothing is sent while who has access can\'t be checked, and the notice waits', async ({ request, signed, slot, advance }) => {
  await register(signed);
  const { home: held } = await slot();
  const prune = held.pruneRoutes;
  for (const failing of [async () => false, async () => { throw new Error('disk full'); }]) {
    held.pruneRoutes = failing;
    if (failing.toString().includes('disk')) advance(30_000);
    else await change(request).catch(() => {});
    await held.push.run();
    const queue = await settled(slot, 1);
    assert.equal(received.length, 0);
    assert.ok(queue.waiting[0].at > held.clock(), 'not again at once');
  }
  held.pruneRoutes = prune;
  advance(30_000);
  await held.push.run();
  await settled(slot, 0);
  assert.equal(received.length, 1);
});
home('each send asks who has access, also when the one before it took long', async ({ request, signed, slot, advance }) => {
  await register(signed);
  answers = [{ status: 503 }];
  await change(request);
  await until(() => received.length, 'the first try');
  const queue = await settled(slot, 1);
  let checks = 0;
  const { home: held } = await slot(), check = held.checkRoutes.bind(held);
  held.checkRoutes = () => { checks += 1; return check(); };
  const batch = [...queue.waiting], still = new AbortController().signal;
  advance(10_000);
  await queue.deliver(batch, still);
  assert.equal(checks, 1);
  advance(2_000);
  await queue.deliver(batch, still);
  assert.equal(checks, 2);
});

home('a refusal of the home\'s key waits, with a new token at the next try', async ({ request, signed, slot, advance }) => {
  await register(signed);
  answers = [{ status: 403 }];
  await change(request);
  await until(() => received.length, 'the first try');
  const queue = await settled(slot, 1);
  advance(19 * 60_000);
  await queue.run();
  assert.equal(received.length, 1);
  advance(60_000);
  await queue.run();
  await settled(slot, 0);
  assert.equal(received.length, 2);
  assert.notEqual(received[1].headers.authorization, received[0].headers.authorization);
});

home('a stop cuts a send short and the notice is sent after the restart', async ({ request, signed, slot, restart }) => {
  await register(signed);
  let release;
  hold = new Promise((resolve) => { release = resolve; });
  await change(request);
  await until(() => received.length, 'the first try');
  const began = Date.now();
  await restart();
  assert.ok(Date.now() - began < 5000, 'the stop does not wait for the push service');
  release();
  hold = null;
  await (await slot()).home.push.run();
  await settled(slot, 0);
  assert.equal(received.length, 2);
});

const apns = { key: web.key, keyId: 'ABCDE12345', teamId: 'TEAM123456', topics: ['test.app'] };
home('a home with both keys names both', async ({ signed }) => {
  const { push } = await (await signed('')).json();
  assert.deepEqual(push.apns, ['test.app']);
  assert.equal(push.web, pushConfig({ web }).web.publicKey);
  assert.deepEqual(push.services, ['fcm.googleapis.com', '*.push.services.mozilla.com', 'web.push.apple.com', '*.notify.windows.com', '*.push.example.org']);
}, { push: { apns, web: { ...web, services: ['*.push.example.org'] } } });

test('the topic is one change at one endpoint, and the expiry a whole hour', () => {
  const sender = (key = web.key) => new PushSender(pushConfig({ web: { ...web, key } }), { clock: () => fixture.now }).browsers;
  const [a, b] = ['a', 'b'].map((n) => new URL(`https://fcm.googleapis.com/fcm/send/${n}`));
  const [one, two] = ['1', '2'].map((n) => n.repeat(64));
  const other = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' });
  assert.equal(sender().topic(one, a), sender().topic(one, a), 'a later push of the change replaces the earlier one');
  assert.equal(new Set([sender().topic(one, a), sender().topic(one, b), sender().topic(two, a), sender(other).topic(one, a)]).size, 4);
  const ttl = (ms) => sender().ttl(new Date(fixture.now + ms).toISOString());
  assert.deepEqual([1000, 3_600_000, 3_601_000, 40 * 86_400_000, 0, -1000].map(ttl), [3600, 3600, 7200, 28 * 86_400, 0, 0]);
  assert.equal(sender().ttl('soon'), 0);
});

home('a route is kept, and nothing sent, while the home has no key for browsers', async ({ request, signed, slot }) => {
  await register(signed);
  await change(request);
  await until(async () => (await settled(slot, 0)).after === 1, 'the notice taken');
  assert.equal(received.length, 0);
  assert.equal((await slot()).home.routes.size, 1);
}, { ...options, push: { apns } });

test('settings for browsers are checked before the home starts', async () => {
  const other = generateKeyPairSync('ec', { namedCurve: 'P-384' }).privateKey.export({ type: 'pkcs8', format: 'pem' });
  for (const bad of [{ contact: undefined }, { contact: 'me' }, { contact: 'http://example.org' }, { key: 'no' }, { key: other }, { services: ['https://push.example.org'] },
    { services: ['*'] }, { services: ['127.0.0.1'] }, { more: 1 }]) assert.throws(() => pushConfig({ web: { ...web, ...bad } }), JSON.stringify(bad));
  const dir = await mkdtemp(path.join(tmpdir(), 'colophon-push-'));
  try {
    // The key as `openssl ecparam -name prime256v1 -genkey -noout` writes it.
    const keyFile = path.join(dir, 'push-web.pem');
    await writeFile(keyFile, privateKey.export({ type: 'sec1', format: 'pem' }));
    const start = async (settings) => {
      await writeFile(path.join(dir, 'config.json'), JSON.stringify({ push: { web: settings } }));
      return spawnSync(process.execPath, [fileURLToPath(new URL('../server.js', import.meta.url)), '--config', path.join(dir, 'config.json')], { encoding: 'utf8' }).stderr;
    };
    assert.match(await start({ keyFile, contact: web.contact }), /No library slots configured/);
    assert.match(await start(web), /push\.web needs keyFile/);
  } finally { await rm(dir, { recursive: true, force: true }); }
});
