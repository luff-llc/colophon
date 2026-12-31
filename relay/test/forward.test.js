// Forwarding to a peer (§13.1), the host side alone: the module and the network are stubbed, so
// what is checked is what home.js does with the module's answers. The time an entries suffix was
// last offered is kept with the forwarding state (it survives a restart) and a clock that moved
// back offers the suffix again at once instead of holding it back.
import assert from 'node:assert/strict';
import https from 'node:https';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import { afterEach, beforeEach, describe, test } from 'node:test';
import { HomeSlot } from '../home.js';

const PEER = 'b'.repeat(32);
const ENTRY = Buffer.from(JSON.stringify({ body: 'e30=', signature: 'AA==' })).toString('base64');

/** A home slot with every dependency stubbed; `posts` counts entries offered to the peer. */
function slot() {
  const h = Object.create(HomeSlot.prototype);
  h.allowPrivatePeers = true; // the network is stubbed
  h.writes = [];
  h.state = null;
  h.key = { memberId: 'a'.repeat(32) };
  h.forward = { peers: {} };
  h.lock = async (f) => f();
  h.note = () => {};
  h.clock = () => 0;
  h.headIfFresh = () => null;
  h.writeJson = async (name, value) => { h.writes.push({ name, value: JSON.parse(JSON.stringify(value)) }); };
  h.wasm = {
    call: (req) => {
      if (req.op === 'pending_page') return { objects: [], more: false };
      if (req.op === 'forward_objects') return { objects: [] };
      if (req.op === 'forward_entries') return { from: 5, entries: [ENTRY], exchange: false };
      throw new Error(`unexpected op ${req.op}`);
    },
  };
  return h;
}

describe('offering entries to a peer', () => {
  let now; let realNow; let realFetch; let posts;
  beforeEach(() => {
    realNow = Date.now; realFetch = globalThis.fetch; posts = 0;
    Date.now = () => now;
    globalThis.fetch = async (url, init) => {
      if (String(url).endsWith('/authority') && init.method === 'POST') posts += 1;
      return { status: 200, text: async () => '', arrayBuffer: async () => new ArrayBuffer(0) };
    };
  });
  afterEach(() => { Date.now = realNow; globalThis.fetch = realFetch; });

  test('the time of the last offer is saved with the forwarding state', async () => {
    const h = slot();
    const row = (h.forward.peers[PEER] = { after: 0, retry: [], head: '' });
    now = 1_000_000;
    await h.forwardTo('http://peer.test', row, PEER);
    assert.equal(posts, 1);
    const saved = h.writes.filter((w) => w.name === 'forward.json').at(-1);
    assert.equal(saved?.value.peers[PEER].entriesAt, 1_000_000, 'saved after the offer');
    // Restarted from what was saved: within 2 s the same suffix is not offered again.
    const back = slot();
    back.forward = saved.value;
    now = 1_001_000;
    await back.forwardTo('http://peer.test', back.forward.peers[PEER], PEER);
    assert.equal(posts, 1);
    now = 1_002_500;
    await back.forwardTo('http://peer.test', back.forward.peers[PEER], PEER);
    assert.equal(posts, 2, 'offered again 2 s later');
  });

  test('an append during the entries request cannot advance the forwarded head', async () => {
    const h = slot();
    const row = { after: 0, retry: [], head: '' };
    now = 1_000;
    let head = { seq: 5 };
    h.headIfFresh = async () => head;
    const sent = [];
    globalThis.fetch = async (url, init) => {
      if (String(url).endsWith('/authority')) head = { seq: 6 };
      else sent.push(JSON.parse(init.body));
      return { status: 200, text: async () => '' };
    };
    await h.forwardTo('http://peer.test', row, PEER);
    assert.deepEqual(sent, [{ seq: 5 }]);
  });

  for (const status of [409, 422, 500]) {
    test(`an entry upload rejected with ${status} does not forward its head`, async () => {
      const h = slot();
      now = 1_000;
      h.headIfFresh = async () => ({ seq: 5 });
      const requests = [];
      globalThis.fetch = async (url, init) => {
        requests.push(init.method);
        return { status, text: async () => 'rejected' };
      };
      const row = { after: 0, retry: [], head: '' };
      await h.forwardTo('http://peer.test', row, PEER);
      now += 1_000;
      await h.forwardTo('http://peer.test', row, PEER);
      assert.deepEqual(requests, ['POST'], 'a throttled retry cannot send the rejected head either');
    });
  }

  for (const name of ['network failure', 'timeout']) {
    test(`an entry upload ending in ${name} does not forward its head`, async () => {
      const h = slot();
      now = 1_000;
      h.headIfFresh = async () => ({ seq: 5 });
      const requests = [];
      globalThis.fetch = async (url, init) => {
        requests.push(init.method);
        throw new Error(name);
      };
      await assert.rejects(h.forwardTo('http://peer.test', { after: 0, retry: [], head: '' }, PEER), { message: name });
      assert.deepEqual(requests, ['POST']);
    });
  }

  for (const status of [200, 204, 421]) {
    test(`an entry upload returning ${status} allows its head`, async () => {
      const h = slot();
      now = 1_000;
      h.headIfFresh = async () => ({ seq: 5 });
      const requests = [];
      globalThis.fetch = async (url, init) => {
        requests.push(init.method);
        return { status: requests.length === 1 ? status : 200, text: async () => '' };
      };
      await h.forwardTo('http://peer.test', { after: 0, retry: [], head: '' }, PEER);
      assert.deepEqual(requests, status === 421 ? ['POST', 'PUT', 'POST'] : ['POST', 'PUT']);
    });
  }

  test('a fork exchange resends the displaced entry before correcting its head, even after convergence', async () => {
    const h = slot();
    now = 1_000;
    const original = JSON.parse(Buffer.from(ENTRY, 'base64'));
    const digest = createHash('sha256').update(Buffer.from(original.body, 'base64')).digest('hex');
    const signed = (digest) => ({ body: Buffer.from(JSON.stringify({ authority: { seq: 5, digest } })).toString('base64') });
    let head = signed(digest);
    h.headIfFresh = async () => head;
    const call = h.wasm.call;
    let converged = false;
    h.wasm.call = (req) => {
      if (req.op === 'authority_page') {
        assert.equal(req.after, 4);
        assert.equal(req.limit, 1);
        // Another correction arrived while the peer was unavailable.
        // The first displaced entry is not the one this peer needs.
        const other = Buffer.from(JSON.stringify({ body: 'W10=' })).toString('base64');
        return { displaced: [other, ENTRY] };
      }
      if (req.op !== 'forward_entries') return call(req);
      return converged ? { entries: [] } : { ...call(req), exchange: true };
    };
    const requests = [];
    let status = 503;
    globalThis.fetch = async (url, init) => {
      requests.push(init.method);
      if (init.method === 'PUT') {
        const offered = h.writes.at(-1).value.peers[PEER].offered;
        assert.deepEqual(offered, JSON.parse(Buffer.from(JSON.parse(init.body).body, 'base64')).authority);
      }
      if (init.method === 'POST') {
        const { from, entries } = JSON.parse(init.body);
        assert.equal(from, 5);
        assert.deepEqual(entries, [original]);
      }
      return { status: init.method === 'POST' ? status : 200, text: async () => '' };
    };
    const base = 'http://peer.test';
    const row = h.forward.peers[PEER] = { after: 0, retry: [], head: '' };
    await h.forwardTo(base, row, PEER);
    assert.deepEqual(requests.splice(0), ['PUT', 'POST']);
    // Both homes learned the winner before the next pass. The peer still
    // needs our old entry to distinguish a valid correction from a fork.
    converged = true;
    head = signed('c'.repeat(64));
    const restored = h.forward.peers[PEER] = h.writes.at(-1).value.peers[PEER];
    await h.forwardTo(base, restored, PEER);
    assert.deepEqual(requests.splice(0), ['POST'], 'a second failure keeps the old offer due');
    status = 409; // a non-standing candidate keeps its conflict response
    await h.forwardTo(base, restored, PEER);
    assert.deepEqual(requests.splice(0), ['POST', 'PUT']);
    await h.forwardTo(base, restored, PEER);
    assert.deepEqual(requests, []);
  });

  test('a head can be sent when there are no entries to upload', async () => {
    const h = slot();
    now = 1_000;
    h.headIfFresh = async () => ({ seq: 5 });
    const call = h.wasm.call;
    h.wasm.call = (req) => req.op === 'forward_entries' ? { ...call(req), entries: [] } : call(req);
    const requests = [];
    globalThis.fetch = async (url, init) => {
      requests.push(init.method);
      return { status: 200, text: async () => '' };
    };
    await h.forwardTo('http://peer.test', { after: 0, retry: [], head: '' }, PEER);
    assert.deepEqual(requests, ['PUT']);
  });

  test('a 422 delays only the same head, without marking it delivered', async () => {
    const h = slot();
    const call = h.wasm.call;
    h.wasm.call = (req) => req.op === 'forward_entries' ? { entries: [] } : call(req);
    let head = { seq: 5, time: 1 };
    h.headIfFresh = async () => head;
    const sent = [];
    let status = 422;
    globalThis.fetch = async (url, init) => {
      assert.equal(init.method, 'PUT');
      sent.push(JSON.parse(init.body).time);
      return { status, text: async () => '' };
    };
    h.forward.peers[PEER] = { after: 0, retry: [], head: '' };
    const pass = () => h.forwardTo('http://peer.test', h.forward.peers[PEER], PEER);
    now = 10_000;
    await pass();
    h.forward = h.writes.at(-1).value;
    assert.equal(h.forward.peers[PEER].head, '');
    now += 1_999;
    await pass();
    assert.deepEqual(sent, [1], 'the saved row keeps the retry due, but not yet');
    assert.equal(h.forward.peers[PEER].head, '');
    now += 1;
    await pass();
    assert.deepEqual(sent, [1, 1], 'retry after two seconds');
    head = { seq: 5, time: 2 };
    await pass();
    assert.deepEqual(sent, [1, 1, 2], 'a fresh head at the same sequence goes at once');
    now -= 1;
    status = 200;
    await pass();
    await pass();
    assert.deepEqual(sent, [1, 1, 2, 2], 'a backward clock allows a retry, success ends it');
    assert.equal(h.forwardIdle.has(PEER), true);
  });

  for (const status of [200, 204, 421]) {
    test(`an entry upload returning ${status} allows a head just refused with 422`, async () => {
      const h = slot();
      const row = { after: 0, retry: [], head: '' };
      now = 1_000;
      h.headIfFresh = async () => ({ seq: 5 });
      const call = h.wasm.call;
      const requests = [];
      h.wasm.call = (req) => req.op === 'forward_entries' && !requests.length ? { entries: [] } : call(req);
      globalThis.fetch = async (url, init) => {
        requests.push(init.method);
        return { status: [422, status, 200, 200][requests.length - 1], text: async () => '' };
      };
      await h.forwardTo('http://peer.test', row, PEER);
      await h.forwardTo('http://peer.test', row, PEER);
      assert.deepEqual(requests, status === 421 ? ['PUT', 'POST', 'PUT', 'POST'] : ['PUT', 'POST', 'PUT']);
      assert.ok(row.head);
    });
  }

  test('an exhausted pass never starts the entries snapshot lock', async () => {
    const h = slot();
    now = 1_000;
    h.lock = async () => { throw new Error('snapshot lock entered'); };
    await h.forwardEntries('http://peer.test', {}, PEER, now);
  });

  test('entries, head and forced retry share the remaining pass deadline', async () => {
    const h = slot();
    const row = { after: 0, retry: [], head: '' };
    h.headIfFresh = async () => ({ seq: 5 });
    now = 0;
    const realTimeout = AbortSignal.timeout;
    const limits = [];
    AbortSignal.timeout = (ms) => { limits.push(ms); return realTimeout(ms); };
    // Simulate work before forwarding entries, then the 421 and head responses.
    h.saveForward = async () => { if (now === 0) now = 11_000; };
    const requests = [];
    globalThis.fetch = async (url) => {
      requests.push(String(url));
      now += requests.length === 1 ? 3_000 : 1_000;
      return { status: requests.length === 1 ? 421 : 200, text: async () => '' };
    };
    try {
      await h.forwardTo('http://peer.test', row, PEER);
      assert.deepEqual(limits, [4_000, 1_000]);
      assert.equal(requests.length, 2, 'no forced retry after the deadline');
      assert.equal(now, 15_000);
    } finally { AbortSignal.timeout = realTimeout; }
  });

  test('new object offers cannot leave entries or a head outside the pass budget', async () => {
    const h = slot();
    h.forwardEntries = async () => { throw new Error('entries forwarding started after deadline'); };
    const row = { after: 0, retry: [], head: '' };
    now = 0;
    h.headIfFresh = async () => ({ seq: 5 });
    h.wasm.call = (req) => {
      if (req.op === 'pending_page') return { objects: [1, 2, 3, 4].map((seq) => ({ seq, kind: 'transition' })) };
      if (req.op === 'forward_objects') return { objects: [ENTRY] };
      if (req.op === 'peer_answer') return { delivered: false, why: 'timeout' };
      throw new Error(`unexpected op after deadline: ${req.op}`);
    };
    let requests = 0;
    globalThis.fetch = async (url) => {
      assert.ok(String(url).endsWith('/pending'));
      requests += 1;
      now += 5_000;
      return { status: 503, arrayBuffer: async () => new ArrayBuffer(0) };
    };
    await h.forwardTo('http://peer.test', row, PEER);
    assert.equal(requests, 3);
    assert.equal(now, 15_000);
    assert.deepEqual(row.retry, [1, 2, 3, 4]);
  });

  test('a clock that moved back offers the suffix again at once', async () => {
    const h = slot();
    const row = (h.forward.peers[PEER] = { after: 0, retry: [], head: '' });
    now = 5_000_000;
    await h.forwardTo('http://peer.test', row, PEER);
    assert.equal(posts, 1);
    now = 4_000_000; // an hour back
    await h.forwardTo('http://peer.test', row, PEER);
    assert.equal(posts, 2, 'not held back until the clock catches up');
  });
});

describe('the forwarding state saved while a pass is offering', () => {
  let realFetch;
  beforeEach(() => { realFetch = globalThis.fetch; });
  afterEach(() => { globalThis.fetch = realFetch; });

  test('a save made by another pass never has the cursor past an object without its retry', async () => {
    const h = slot();
    const listed = { seq: 7, digest: 'd'.repeat(64), kind: 'transition', envelope: ENTRY };
    h.wasm.call = (req) => {
      if (req.op === 'pending_page') return { objects: req.after < 7 ? [listed] : [], more: false };
      if (req.op === 'forward_objects') return { objects: [ENTRY] };
      if (req.op === 'forward_entries') return { from: 0, entries: [], exchange: false };
      if (req.op === 'peer_answer') return { delivered: false, why: 'status 503' };
      throw new Error(`unexpected op ${req.op}`);
    };
    let release; let offered;
    const asked = new Promise((r) => { offered = r; });
    let calls = 0;
    globalThis.fetch = async () => {
      calls += 1;
      if (calls === 1) { offered(); await new Promise((r) => { release = r; }); }
      return { status: 503, text: async () => '', arrayBuffer: async () => new ArrayBuffer(0) };
    };
    const row = (h.forward.peers[PEER] = { after: 0, retry: [], head: '' });
    const pass = h.forwardTo('http://peer.test', row, PEER);
    await asked; // the pass is offering seq 7, and has not heard back
    await h.saveForward(); // another peer's pass saves now; then the process dies
    const saved = h.writes.filter((w) => w.name === 'forward.json').at(-1).value.peers[PEER];
    assert.ok(saved.after < 7 || saved.retry.includes(7), `cursor ${saved.after} without retry ${JSON.stringify(saved.retry)}`);
    release();
    await pass;
    const last = h.writes.filter((w) => w.name === 'forward.json').at(-1).value.peers[PEER];
    assert.deepEqual([last.after, last.retry], [7, [7]], 'after the pass: past it, and to be offered again');
  });
});

test('peer requests refuse unsafe endpoints, mixed DNS answers and redirects', async () => {
  const h = slot();
  h.allowPrivatePeers = false;
  const init = { method: 'POST', body: '{}', signal: AbortSignal.timeout(1000) };
  const original = globalThis.fetch;
  let requests = 0;
  globalThis.fetch = async (_url, options) => {
    requests++;
    assert.equal(options.redirect, 'manual');
    return new Response(null, { status: 307 });
  };
  try {
    for (const base of ['https://user@peer.example', 'https://127.0.0.1', 'https://2130706433', 'https://0x7f.1', 'https://127.1:443/x', 'https://[::1]',
      'https://peer.example:8080', 'http://peer.example']) {
      await assert.rejects(() => h.fetchPeer(base + '/pending', init), /peer endpoint/i);
    }
    for (const address of ['127.0.0.1', '169.254.0.1', '10.0.0.1', '100.64.0.1', 'fd00::1', 'fe80::1', '::ffff:7f00:1']) {
      h.lookupPeer = async () => [{ address: '8.8.8.8' }, { address }];
      await assert.rejects(() => h.fetchPeer('https://peer.example/pending', init), /peer address/i);
    }
    assert.equal(requests, 0);
    h.allowPrivatePeers = true;
    await assert.rejects(() => h.fetchPeer('http://127.0.0.1:8080/pending', init), /redirect/i);
    assert.equal(requests, 1);
  } finally { globalThis.fetch = original; }
});

test('forwarding retries a byte-limited authority batch in contiguous parts', async () => {
  const h = slot();
  h.wasm.call = () => ({ from: 5, entries: [ENTRY, ENTRY, ENTRY], exchange: false });
  const offered = [];
  const original = globalThis.fetch;
  globalThis.fetch = async (_url, init) => {
    const { from, entries } = JSON.parse(init.body);
    offered.push([from, entries.length]);
    return new Response(null, { status: entries.length > 2 ? 413 : 200 });
  };
  try {
    await h.forwardEntries('http://peer.test', {}, PEER, Date.now() + 5000);
    assert.deepEqual(offered, [[5, 3], [5, 1], [6, 2]]);
  } finally { globalThis.fetch = original; }
});

test('public peer TLS dials a checked address with the appointed server name', async () => {
  const h = slot();
  h.allowPrivatePeers = false;
  h.lookupPeer = async host => {
    assert.equal(host, 'peer.example');
    return [{ address: '8.8.8.8' }];
  };
  const original = https.request;
  let dials = 0;
  https.request = (options, callback) => {
    dials++;
    assert.equal(options.hostname, '8.8.8.8');
    assert.equal(options.servername, 'peer.example');
    assert.equal(options.headers.host, 'peer.example');
    assert.equal(options.path, '/slot/pending');
    const req = new EventEmitter();
    req.end = () => callback(Object.assign(Readable.from([]), { statusCode: 302, headers: {} }));
    return req;
  };
  try {
    await assert.rejects(h.fetchPeer('https://peer.example/slot/pending', {
      method: 'POST', body: '{}', signal: AbortSignal.timeout(1000),
    }), /redirect/i);
    assert.equal(dials, 1);
  } finally { https.request = original; }
});
