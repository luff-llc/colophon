// A browser waiting to be let in, against a fake home: it hears a "Don't Allow", its request ends, an older home can't
// tell it, and no answer is never read as any of those. No engine and no real time.
import { describe, expect, test } from 'bun:test';
import { HomeTransportError } from '../src/session/errors.js';
import { REQUEST_LIFETIME_MS } from '../src/session/home-inbox.js';
import { checkDelayMs, JoinWait, type JoinWaitState } from '../src/session/join-wait.js';
import { waitingLines, webLibraryWords } from '../src/session/web-library.js';
import type { HomeAnswer, HomeRequest, HomeTransport } from '../src/session/transport.js';

const MADE = Date.parse('2026-12-20T09:00:00Z');
const ID = 'ab'.repeat(16);
const HOME = 'https://home.example/v1/libraries/x';
const request = new TextEncoder().encode(JSON.stringify({ body: btoa(JSON.stringify({ kind: 'app', created: '2026-12-20T09:00:00Z' })), signature: '' }));
const answer = (status: number, body: unknown = {}, headers: HomeAnswer['headers'] = []): HomeAnswer =>
  ({ status, headers, body: new TextEncoder().encode(JSON.stringify(body)) });
const held = (declinedMs: number | null = null) => ({ id: ID, state: declinedMs === null ? 'waiting' : 'declined', askedMs: MADE, endsMs: MADE + REQUEST_LIFETIME_MS, declinedMs });

class Page {
  hidden = false;
  listeners = new Set<() => void>();
  addEventListener(_: 'visibilitychange', listener: () => void) { this.listeners.add(listener); }
  removeEventListener(_: 'visibilitychange', listener: () => void) { this.listeners.delete(listener); }
  show(visible: boolean) { this.hidden = !visible; for (const l of this.listeners) l(); }
}

function world(home: (r: HomeRequest) => HomeAnswer | Promise<HomeAnswer>, join: () => Promise<boolean> = async () => false) {
  const w = {
    now: MADE, sent: [] as string[], joins: 0, states: [] as JoinWaitState[], errors: [] as unknown[], page: new Page(),
    next: undefined as { run: () => void; ms: number } | undefined, home, join,
  };
  const transport: HomeTransport = { send: async r => { w.sent.push(`${r.method} ${r.url.slice(HOME.length)}`); return w.home(r); } };
  const wait = new JoinWait({
    home: HOME, request, transport, page: w.page, now: () => w.now,
    join: () => { w.joins += 1; return w.join(); },
    changed: s => { w.states.push(s); }, checked: (_, error) => { w.errors.push(error); },
    later: (run, ms) => { const timer = { run, ms }; w.next = timer; return () => { if (w.next === timer) w.next = undefined; }; },
  });
  /** Lets the next check that is due run to its end. */
  const tick = async () => {
    const due = w.next;
    if (!due) throw new Error('no check is due');
    w.next = undefined; w.now += due.ms; due.run();
    await new Promise(resolve => setTimeout(resolve, 0));
  };
  return { w, wait, tick };
}

describe('a browser waiting to be let in', () => {
  test('posts its request once, then reads its answer, and stops at a decline', async () => {
    const { w, wait, tick } = world(r => r.method === 'POST' ? answer(201, held()) : answer(200, held()));
    await wait.start();
    expect(wait.state).toEqual({ kind: 'waiting', inbox: 'kept', endsMs: MADE + REQUEST_LIFETIME_MS });
    await tick();
    w.home = () => answer(200, held(MADE + 9000));
    await tick();
    expect(w.sent).toEqual(['POST /requests', `GET /requests/${ID}`, `GET /requests/${ID}`]);
    expect(wait.state).toEqual({ kind: 'declined', atMs: MADE + 9000 });
    expect(w.next).toBeUndefined();
  });

  test('being let in ends the wait before the inbox is asked', async () => {
    const { w, wait } = world(() => answer(500), async () => true);
    await wait.start();
    expect(w.states).toEqual([{ kind: 'admitted' }]);
    expect(w.sent).toEqual([]);
    expect(w.next).toBeUndefined();
  });

  test('a home with no inbox, or one that takes no app request, says so and the request still ends', async () => {
    for (const none of [answer(404), answer(405), answer(403, { result: 'notADevice' })]) {
      const { w, wait, tick } = world(() => none);
      await wait.start();
      expect(wait.state).toMatchObject({ kind: 'waiting', inbox: 'none' });
      await tick();
      expect(w.sent.length).toBe(1);
      w.now = MADE + REQUEST_LIFETIME_MS - 2000;
      await wait.check(true);
      expect(w.next?.ms).toBe(2000);
      await tick();
      expect(wait.state).toEqual({ kind: 'ended', atMs: MADE + REQUEST_LIFETIME_MS });
      expect(w.next).toBeUndefined();
    }
  });

  test('no answer, a busy home or an unnamed refusal is never "no inbox"', async () => {
    const offline = () => { throw new HomeTransportError('offline', 'offline'); };
    for (const fails of [offline, () => answer(503), () => answer(429, { result: 'tooMany' }, [{ name: 'Retry-After', value: '60' }]), () => answer(403)]) {
      const { w, wait } = world(fails);
      await wait.start();
      expect(wait.state).toMatchObject({ kind: 'waiting', inbox: 'unknown' });
      w.home = () => answer(200, held());
      w.now += 60_000;
      await wait.check(false);
      expect(wait.state).toMatchObject({ kind: 'waiting', inbox: 'kept' });
    }
    // The library itself can't be reached: its inbox is not asked, and the check says why.
    const { w, wait } = world(() => answer(404), offline);
    await wait.start();
    expect(w.sent).toEqual([]);
    expect(w.errors[0]).toBeInstanceOf(HomeTransportError);
    expect(wait.state).toMatchObject({ kind: 'waiting', inbox: 'unknown' });
  });

  test('a request the home lost is sent again', async () => {
    const { w, wait, tick } = world(r => r.method === 'POST' ? answer(201, held()) : answer(404));
    await wait.start(); await tick(); await tick();
    expect(w.sent).toEqual(['POST /requests', `GET /requests/${ID}`, 'POST /requests']);
    expect(wait.state).toMatchObject({ kind: 'waiting', inbox: 'kept' });
  });

  test('slows down, pauses while hidden, and looks at once when the page shows again', async () => {
    expect([0, 4, 60].map(minutes => checkDelayMs(minutes * 60_000))).toEqual([5_000, 15_000, 60_000]);
    const { w, wait } = world(() => answer(200, held()));
    await wait.start();
    w.page.show(false);
    expect(w.next).toBeUndefined();
    w.page.show(true);
    await new Promise(resolve => setTimeout(resolve, 0));
    expect(w.joins).toBe(2);
    expect(w.next?.ms).toBe(5_000);
    wait.stop();
    expect(w.next).toBeUndefined();
    expect(w.page.listeners.size).toBe(0);
  });
});

test('the waiting screen says how it ends, and whether a refusal can reach this browser', () => {
  const words = webLibraryWords('Notes', 'your notes');
  const lines = (inbox: 'unknown' | 'kept' | 'none') => waitingLines(words, { kind: 'waiting', inbox, endsMs: MADE + REQUEST_LIFETIME_MS }, MADE);
  const ends = words.ends(MADE + REQUEST_LIFETIME_MS);
  for (const inbox of ['unknown', 'kept', 'none'] as const) {
    expect(lines(inbox).filter(l => l.includes(ends)).length).toBe(1);
    expect(lines(inbox).some(l => l.includes(words.noRefusal))).toBe(inbox === 'none');
  }
  expect(lines('kept')[0]).toBe(words.waitingStepAtHome);
});
