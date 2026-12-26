// A browser waiting to be let in, against a fake home: it hears a "Don't Allow", its request ends, an older home can't
// tell it, and no answer is never read as any of those. No engine and no real time.
import { describe, expect, test } from 'bun:test';
import { HomeTransportError } from '../src/session/errors.js';
import { REQUEST_LIFETIME_MS } from '../src/session/home-inbox.js';
import { checkDelayMs, JoinWait, type JoinWaitState } from '../src/session/join-wait.js';
import { checkedLine, waitingLines, webLibraryWords } from '../src/session/web-library.js';
import type { HomeAnswer, HomeRequest, HomeTransport } from '../src/session/transport.js';

const MADE = Date.parse('2026-12-20T09:00:00Z');
const ID = 'ab'.repeat(16);
const HOME = 'https://home.example/v1/libraries/x';
const request = new TextEncoder().encode(JSON.stringify({ body: btoa(JSON.stringify({ kind: 'app', created: '2026-12-20T09:00:00Z' })), signature: '' }));
const answer = (status: number, body: unknown = {}, headers: HomeAnswer['headers'] = []): HomeAnswer =>
  ({ status, headers, body: new TextEncoder().encode(JSON.stringify(body)) });
const held = (declinedMs: number | null = null) => ({ id: ID, state: declinedMs === null ? 'waiting' : 'declined', askedMs: MADE, endsMs: MADE + REQUEST_LIFETIME_MS, declinedMs });

function world(home: (r: HomeRequest) => HomeAnswer | Promise<HomeAnswer>, join: () => Promise<boolean | 'letIn'> = async () => false) {
  const w = { now: MADE, sent: [] as string[], states: [] as JoinWaitState[], home, join };
  const transport: HomeTransport = { send: async r => { w.sent.push(`${r.method} ${r.url.slice(HOME.length)}`); return w.home(r); } };
  const wait = new JoinWait({ home: HOME, request, transport, now: () => w.now, join: () => w.join(), changed: s => { w.states.push(s); } });
  /** Runs the next check when it is due. */
  const tick = async () => {
    if (wait.nextMs === undefined) throw new Error('no check is due');
    w.now += wait.nextMs;
    await wait.check();
  };
  return { w, wait, tick };
}

describe('a browser waiting to be let in', () => {
  test('posts its request once, then reads its answer, and stops at a decline', async () => {
    const { w, wait, tick } = world(r => r.method === 'POST' ? answer(201, held()) : answer(200, held()));
    await wait.check();
    expect(wait.state).toEqual({ kind: 'waiting', inbox: 'kept', endsMs: MADE + REQUEST_LIFETIME_MS });
    await tick();
    w.home = () => answer(200, held(MADE + 9000));
    await tick();
    expect(w.sent).toEqual(['POST /requests', `GET /requests/${ID}`, `GET /requests/${ID}`]);
    expect(wait.state).toEqual({ kind: 'declined', atMs: MADE + 9000 });
    expect(wait.nextMs).toBeUndefined();
  });

  test('says what it reads with its request, once its home is known to take that', async () => {
    for (const reads of ['6; Taupe/1.4', undefined]) {
      const sent: HomeRequest[] = [];
      let joined = false;
      const transport: HomeTransport = { send: async r => { sent.push(r); return answer(r.method === 'POST' ? 201 : 200, held()); } };
      const wait = new JoinWait({ home: HOME, request, transport, now: () => MADE, changed: () => {},
        join: async () => { joined = true; return false; }, reads: () => { expect(joined).toBe(true); return reads; } });
      await wait.check();
      await wait.check();
      expect(sent.map(r => r.headers.find(h => h.name === 'Colophon-Reads')?.value)).toEqual([reads, undefined]);
    }
  });

  test('the home’s dates count only within the life this browser signed, and a decline is still asked about', async () => {
    const END = MADE + REQUEST_LIFETIME_MS;
    for (const [said, ends] of [[END + 86_400_000 * 365, END], [0, END], [END - 5000, END - 5000]] as const) {
      const { wait } = world(() => answer(201, { ...held(), endsMs: said }));
      await wait.check();
      expect(wait.state).toEqual({ kind: 'waiting', inbox: 'kept', endsMs: ends });
    }
    for (const [said, at] of [[1, MADE], [END * 2, MADE + 60_000], [MADE + 5000, MADE + 5000]] as const) {
      const { w, wait } = world(() => answer(201, held(said)));
      w.now += 60_000;
      await wait.check();
      expect(wait.state).toEqual({ kind: 'declined', atMs: at });
    }
    // No date at all is no answer.
    for (const declinedMs of ['yesterday', 1e300, -1, true]) {
      const { wait } = world(() => answer(201, { ...held(), declinedMs }));
      await wait.check();
      expect(wait.state).toMatchObject({ kind: 'waiting', inbox: 'unknown' });
    }
    // The library itself says who is in.
    const { w, wait } = world(() => answer(201, held(MADE)));
    await wait.check();
    w.join = async () => true;
    await wait.check();
    expect(wait.state).toEqual({ kind: 'admitted' });
  });

  test('being let in ends the wait before the inbox is asked', async () => {
    const { w, wait } = world(() => answer(500), async () => true);
    await wait.check();
    expect(w.states).toEqual([{ kind: 'admitted' }]);
    expect(w.sent).toEqual([]);
    expect(wait.nextMs).toBeUndefined();
  });

  test('let in before the check is compared: it waits for the person, and never past into an end', async () => {
    let outcome: boolean | 'letIn' = 'letIn';
    const { w, wait, tick } = world(() => answer(201, held()), async () => outcome);
    await wait.check();
    expect(wait.state).toEqual({ kind: 'waiting', inbox: 'unknown', letIn: true });
    expect(w.sent).toEqual([]);
    w.now = MADE + REQUEST_LIFETIME_MS + 1;
    await tick();
    expect(wait.state).toMatchObject({ kind: 'waiting', letIn: true });
    outcome = true;
    await wait.check();
    expect(wait.state).toEqual({ kind: 'admitted' });
  });

  test('a home with no inbox, or one that takes no app request, says so and the request still ends', async () => {
    for (const none of [answer(404), answer(405), answer(403, { result: 'notADevice' })]) {
      const { w, wait, tick } = world(() => none);
      await wait.check();
      expect(wait.state).toMatchObject({ kind: 'waiting', inbox: 'none' });
      await tick();
      expect(w.sent.length).toBe(1);
      w.now = MADE + REQUEST_LIFETIME_MS - 2000;
      expect(wait.nextMs).toBe(2000);
      await tick();
      expect(wait.state).toEqual({ kind: 'ended', atMs: MADE + REQUEST_LIFETIME_MS });
      expect(wait.nextMs).toBeUndefined();
    }
  });

  test('no answer, a busy home or an unnamed refusal is never "no inbox"', async () => {
    const offline = () => { throw new HomeTransportError('offline', 'offline'); };
    for (const fails of [offline, () => answer(503), () => answer(429, { result: 'tooMany' }, [{ name: 'Retry-After', value: '60' }]), () => answer(403)]) {
      const { w, wait } = world(fails);
      await wait.check();
      expect(wait.state).toMatchObject({ kind: 'waiting', inbox: 'unknown' });
      w.home = () => answer(200, held());
      w.now += 60_000;
      await wait.check();
      expect(wait.state).toMatchObject({ kind: 'waiting', inbox: 'kept' });
    }
    // The library itself can't be reached: its inbox is not asked, and the check says why.
    const { w, wait } = world(() => answer(404), offline);
    expect(await wait.check().catch(error => error)).toBeInstanceOf(HomeTransportError);
    expect(w.sent).toEqual([]);
    expect(wait.state).toMatchObject({ kind: 'waiting', inbox: 'unknown' });
  });

  test('a check that gets no answer keeps the time of the last one that did, and says why', async () => {
    const words = webLibraryWords('Notes', 'your notes');
    let fails: unknown;
    const { w, wait } = world(() => answer(200, held()), async () => { if (fails) throw fails; return false; });
    const line = async (asked = false) => checkedLine(words, { error: await wait.check().then(() => undefined, error => error), checkedMs: wait.checkedMs, asked }, w.now);
    expect(await line()).toBe('Checked just now.');
    expect(await line(true)).toBe('Not let in yet. Notes keeps checking while this page is open. Checked just now.');
    w.now += 10 * 60_000;
    fails = new HomeTransportError('offline', 'offline');
    const offline = await line();
    expect(offline.startsWith('Not online. This browser keeps asking when it’s back. Checked at ')).toBe(true);
    expect(wait.checkedMs).toBe(MADE);
    expect(wait.nextMs).toBeGreaterThan(0);
    fails = undefined;
    expect(await line()).toBe('Checked just now.');
  });

  test('a request the home lost is sent again', async () => {
    const { w, wait, tick } = world(r => r.method === 'POST' ? answer(201, held()) : answer(404));
    await wait.check(); await tick(); await tick();
    expect(w.sent).toEqual(['POST /requests', `GET /requests/${ID}`, 'POST /requests']);
    expect(wait.state).toMatchObject({ kind: 'waiting', inbox: 'kept' });
  });

  test('checks less often as time passes, and quickly again when the person is back', async () => {
    expect([0, 4, 60].map(minutes => checkDelayMs(minutes * 60_000))).toEqual([5_000, 15_000, 60_000]);
    const { w, wait } = world(() => answer(200, held()));
    await wait.check();
    w.now += 60 * 60_000;
    expect(wait.nextMs).toBe(60_000);
    wait.looking();
    expect(wait.nextMs).toBe(5_000);
    wait.stop();
    expect(wait.nextMs).toBeUndefined();
  });
});

test('the waiting screen says how it ends, whether a refusal can reach this browser, and its check', () => {
  const words = webLibraryWords('Notes', 'your notes');
  const lines = (inbox: 'unknown' | 'kept' | 'none') => waitingLines(words, { kind: 'waiting', inbox, endsMs: MADE + REQUEST_LIFETIME_MS }, 'ABCD-EFGH-JKMN', MADE);
  const ends = words.ends(MADE + REQUEST_LIFETIME_MS);
  for (const inbox of ['unknown', 'kept', 'none'] as const) {
    expect(lines(inbox).filter(l => l.includes(ends)).length).toBe(1);
    expect(lines(inbox).some(l => l.includes(words.noRefusal))).toBe(inbox === 'none');
    expect(lines(inbox)).toContain(words.checkIs('ABCD-EFGH-JKMN'));
  }
  expect(lines('kept')[0]).toBe(words.waitingStepAtHome);
  const comparing = (letIn?: true) => waitingLines(words, { kind: 'waiting', inbox: 'kept', ...(letIn ? { letIn } : {}) }, 'ABCD-EFGH-JKMN', MADE, 'Ana’s iPhone', true);
  expect(comparing()).toContain(words.compare('ABCD-EFGH-JKMN'));
  expect(comparing()).not.toContain(words.checkIs('ABCD-EFGH-JKMN'));
  expect(comparing(true)).toEqual(['ABCD-EFGH-JKMN', words.letInCompare, words.letInDiffers]);
});
