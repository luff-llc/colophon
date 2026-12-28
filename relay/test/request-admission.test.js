import assert from 'node:assert/strict';
import { test } from 'node:test';
import { HomeSlot } from '../home.js';

import { PassThrough } from 'node:stream';
import { ServerResponse } from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createRelay } from '../relay.js';

class HttpError extends Error {
  constructor(status) { super(String(status)); this.status = status; }
}

function slot() {
  return new HomeSlot({
    slot: { name: 'home' }, clock: () => 0, limits: {},
    deps: { HttpError, clientAddress: () => 'local' },
  });
}

test('GET and PUT reject noncanonical home paths before dispatch', async () => {
  const h = slot();
  h.keepLease = async () => assert.fail('dispatched a noncanonical path');
  for (const method of ['GET', 'PUT']) {
    for (const suffix of ['a/../b', 'a/%2e%2e/b', 'a/%2E%2e/b', 'a//b', 'a\\b', 'a/./b', 'a%62', 'b/']) {
      const raw = '/v1/libraries/home/records/' + suffix;
      const url = new URL(raw, 'http://relay.invalid');
      const rest = url.pathname.split('/records/')[1];
      await assert.rejects(h.handle({ method, url: raw }, {}, url, 'records', rest), { status: 400 });
    }
    const url = new URL('http://relay.invalid/v1/libraries/home/records/b');
    await assert.rejects(h.handle({ method, url: url.pathname }, {}, url, 'records', 'c'), { status: 400 });
  }
});

test('the module receives the routed path and the original query', async () => {
  const h = slot();
  h.wasm = { call: (request) => {
    if (request.op === 'limits') return {};
    assert.equal(request.op, 'access');
    assert.equal(request.path, '/changes?namespace=a%2Eb&after=');
    return { allowed: true };
  } };
  await h.access({ method: 'GET', url: '/v1/libraries/home/changes?namespace=a%2Eb&after=', headers: {} },
    'changes', null, null, null);
});

test('protected PUTs with missing or malformed calls are refused before reading', async () => {
  const h = slot();
  h.keepLease = async () => {};
  h.deps.readBody = () => assert.fail('read before challenge');
  h.wasm = { call: ({ call }) => ({ parsed: call === 'Y2FsbA==', hasBodyDigest: false }) };
  h.access = async () => { throw new HttpError(401); };
  const section = 'records';
  const rest = 'blobs/' + '0'.repeat(64);
  const path = `/v1/libraries/home/${section}/${rest}`;
  for (const authorization of [undefined, 'Bearer token', 'Colophon bm90LWpzb24', 'Colophon Y2FsbA']) {
    const req = { method: 'PUT', url: path, headers: { authorization } };
    await assert.rejects(h.handle(req, {}, new URL(path, 'http://relay.invalid'), section, rest), { status: 401 });
  }
});

test('bodies here share their room across slots until the handler settles, and the address that holds the most gives way', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'colophon-admission-'));
  const relay = await createRelay({ dataDir: dir, libraries: { a: { open: true }, b: { open: true } },
    limits: { inFlightBodyBytes: 8, bodyRequestsPerAddress: 1, bodyIdleMs: 150 } });
  function upload(name, address, length, batch = false) {
    const req = Object.assign(new PassThrough(), {
      url: `/v1/libraries/${name}/records/${batch ? 'batch' : 'ops/a/notes/1.json'}`,
      method: batch ? 'POST' : 'PUT', socket: { remoteAddress: address },
      headers: { 'content-length': String(length), 'if-none-match': '*', 'content-type': 'application/json' },
    });
    const res = new ServerResponse(req);
    const done = new Promise(resolve => { res.end = () => { res.emit('finish'); resolve(res); }; });
    relay.listener(req, res);
    return { req, done };
  }
  const arriving = async (name, address, length, sent) => {
    const { req, done } = upload(name, address, length);
    await new Promise(resolve => req.once('newListener', function watch(event) {
      if (event === 'data') resolve(); else req.once('newListener', watch);
    }));
    req.write(sent);
    await new Promise(resolve => setTimeout(resolve, 10));
    return { req, done };
  };
  const first = await arriving('a', '127.0.0.1', 8, '');
  try {
    const same = upload('b', '127.0.0.1', 1);
    same.req.end('1');
    const refused = await same.done;
    assert.equal(same.req.readableLength, 1, 'refusal did not consume the body');
    assert.deepEqual([refused.statusCode, refused.getHeader('retry-after')], [503, '1'], 'one at a time for each address');
    const other = upload('b', '127.0.0.2', 8);
    other.req.end(Buffer.alloc(8));
    assert.equal((await other.done).statusCode, 201, 'a length that is only declared takes no room');
    assert.equal((await first.done).statusCode, 408, 'and an upload that sends nothing is given up');

    const most = await arriving('a', '127.0.0.1', 8, '1234567');
    const less = upload('a', '127.0.0.2', 2);
    less.req.end('12');
    assert.equal((await less.done).statusCode, 201);
    assert.equal((await most.done).statusCode, 503, 'the address that holds the most gave way');
    const little = await arriving('b', '127.0.0.1', 4, '123');
    const more = upload('b', '127.0.0.2', 7);
    more.req.end('1234567');
    assert.equal((await more.done).statusCode, 503, 'the one that would hold the most is refused');
    little.req.end('short');
    assert.equal((await little.done).statusCode, 400);
    const b = await relay.slot('b');
    const put = b.putImmutable.bind(b);
    let entered, release;
    const storing = new Promise(resolve => { entered = resolve; });
    const gate = new Promise(resolve => { release = resolve; });
    b.putImmutable = async (...args) => { entered(); await gate; return put(...args); };
    const retry = upload('b', '127.0.0.1', 8);
    retry.req.end(Buffer.alloc(8));
    await storing;
    try {
      const duringStore = upload('a', '127.0.0.2', 1);
      duringStore.req.end('a');
      assert.equal((await duringStore.done).statusCode, 503);
    } finally { release(); }
    assert.equal((await retry.done).statusCode, 200, 'the same record again');
    const tooLarge = upload('b', '127.0.0.1', 9);
    tooLarge.req.end(Buffer.alloc(9));
    assert.equal((await tooLarge.done).statusCode, 413);
    assert.equal(tooLarge.req.readableLength, 9);
  } finally { first.req.end(); await first.done; await relay.close(); await rm(dir, { recursive: true, force: true }); }
});

test('an unparseable request target answers 400', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'colophon-target-'));
  const relay = await createRelay({ dataDir: dir, libraries: { a: { open: true } } });
  try {
    for (const method of ['GET', 'OPTIONS']) {
      const req = { url: '//', method, headers: {} };
      const res = new ServerResponse(req);
      const done = new Promise(resolve => { res.end = () => { res.emit('finish'); resolve(); }; });
      relay.listener(req, res);
      await done;
      assert.equal(res.statusCode, 400);
    }
    await assert.rejects(relay.upgrade({ url: '//' }, () => assert.fail('accepted an invalid target')), { status: 400 });
  } finally { await relay.close(); await rm(dir, { recursive: true, force: true }); }
});
