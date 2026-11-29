// NowPlayingSession over real endpoints of two members of a local account (the core in wasm), an in-memory carrier and
// a manual clock with the fast policy, so lapses and gates are short: every transition the kit adds to the cell, and
// that the app is told to pause exactly once per loss of the role. The JavaScript counterpart of the Swift kit's
// NowPlayingSessionTests, case for case.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { accountOf, MemoryClaimStore, type CellCarrier, type CellHostEvent, type ClaimStore, type StreamCell } from '../src/hosts/index.js';
import { glue, init } from '../src/session/index.js';
import {
  NowPlayingAnchor, NowPlayingSession, type NowPlayingEvent, type NowPlayingOptions, type NowPlayingPauseReason, type NowPlayingPlayback,
  type NowPlayingRequestOutcome,
} from '../src/listening/index.js';
import { approveByScan, Device } from '../test05/support.ts';
import { ManualClock, settle, TestStore } from './fakes.ts';

const NS = 'listening.podcasts';

/** Every frame one cell sends reaches every other attached cell, in order, a moment later. */
class LoopCarrier {
  readonly cells = new Set<StreamCell>();
  view(): CellCarrier {
    let mine: StreamCell | undefined;
    return {
      attach: cell => { mine = cell; this.cells.add(cell); queueMicrotask(() => cell.linkUp()); },
      detach: cell => { this.cells.delete(cell); },
      sendSession: frame => { const from = mine; queueMicrotask(() => { for (const c of [...this.cells]) if (c !== from) c.deliver(frame); }); return true; },
    };
  }
}

/** One device: its session, the events it heard (with whether a `pass` had left the device when each `pause` arrived). */
class Player {
  readonly events: NowPlayingEvent[] = [];
  readonly passSentAtPause: boolean[] = [];
  readonly log: CellHostEvent[] = [];
  constructor(readonly name: string, readonly session: NowPlayingSession, readonly store: ClaimStore) {
    session.cellForTests?.host.on(e => this.log.push(e as CellHostEvent));
    session.on(e => { this.events.push(e); if (e.type === 'pause') this.passSentAtPause.push(this.sent('pass') > 0); });
  }
  get id(): string { return this.session.member; }
  get pauses(): NowPlayingPauseReason[] { return this.events.flatMap(e => e.type === 'pause' ? [e.reason] : []); }
  sent(kind: string): number { return this.log.filter(e => e.type === 'sent' && e.kind === kind).length; }
  get holds(): boolean { return this.session.state.isHolder; }
  asked(): boolean { return this.log.some(e => e.type === 'session' && e.event.event === 'askReceived'); }
}

let first: Device; let second: Device;
beforeAll(async () => {
  await init();
  first = await Device.make({ namespaces: [NS] });
  await first.session.create();
  second = await Device.make({ medium: first.medium, namespaces: [NS] });
  await second.session.restore();
  await approveByScan(second.session, first.session);
  await second.session.refresh();
  if (second.session.phase.kind !== 'ready') throw new Error(second.describe());
});
afterAll(() => { first.close(); second.close(); });

function policy(change: Record<string, number> = {}): string {
  const p = JSON.parse(glue.session_default_policy()) as Record<string, unknown>;
  return JSON.stringify({ ...p, beatMs: 400, holderTimeoutMs: 1_500, askTimeoutMs: 300, presenceTimeoutMs: 1_500, ...change });
}
/** The fast policy with beats every 100 ms, under `askTimeoutMs`: an asker that keeps hearing a silent holder keeps asking. */
const chatty = (): string => policy({ beatMs: 100 });

interface World { clock: ManualClock; carrier: LoopCarrier }
const world = (): World => ({ clock: new ManualClock(), carrier: new LoopCarrier() });

async function player(w: World, device: Device, name: string, label: string, extra: { options?: Partial<NowPlayingOptions>; store?: ClaimStore; live?: boolean } = {}): Promise<Player> {
  const store = extra.store ?? new MemoryClaimStore();
  const account = accountOf(device.session);
  const session = await NowPlayingSession.openWith({
    member: account.member, clock: w.clock, streamLive: extra.live ?? true,
    options: { label, cellPolicy: policy(), ...extra.options },
    make: () => ({ account, carrier: w.carrier.view(), namespace: '', cell: '', store }),
  });
  await settle();
  return new Player(name, session, store);
}
/** Waits, letting the cells' jobs run, for `condition` (the clock does not move). */
async function eventually(what: string, condition: () => boolean, rounds = 2_000): Promise<void> {
  for (let i = 0; i < rounds; i++) {
    if (condition()) return;
    await settle(5);
    if (i % 20 === 0) await new Promise(resolve => setTimeout(resolve, 1));
  }
  throw new Error(`${what} did not happen`);
}
const anchorOf = (o: NowPlayingRequestOutcome): NowPlayingAnchor | undefined => o.kind === 'play' || o.kind === 'playLocally' ? o.start?.anchor : undefined;
/** `a` takes the free cell and plays from `positionMs`. */
async function play(a: Player, positionMs: number, ratePermille = 1_000): Promise<void> {
  const o = await a.session.requestPlayback();
  if (o.kind !== 'play') throw new Error(`${a.name} did not get the free cell: ${JSON.stringify(o)}`);
  a.session.update({ episode: 'ep-1', show: 'show-1', positionMs, ratePermille, playing: true });
  await settle();
}
/** A holder `a` that is reachable but whose app does not answer asks, and `b` following it, under the chatty policy. */
async function silentHolder(w: World, extra: { b?: Partial<NowPlayingOptions>; storeB?: ClaimStore; from?: number } = {}): Promise<{ a: Player; b: Player }> {
  const a = await player(w, first, 'A', 'Kitchen iPad', { options: { cellPolicy: chatty() } });
  const b = await player(w, second, 'B', 'Car', { options: { cellPolicy: chatty(), ...extra.b }, ...(extra.storeB ? { store: extra.storeB } : {}) });
  a.session.ignoresAsksForTests = true;
  await play(a, extra.from ?? 0);
  await eventually('B follows A', () => b.session.state.holder?.id === a.id);
  return { a, b };
}
const close = async (...players: Player[]): Promise<void> => { for (const p of players) p.session.close(); await settle(); };

describe('NowPlayingSession over real endpoints', () => {
  // Ask and pass

  test('an ask is passed automatically with the final anchor at the exact position, and the holder pauses once', async () => {
    const w = world();
    const a = await player(w, first, 'A', 'Kitchen iPad'); const b = await player(w, second, 'B', 'Car');
    await play(a, 60_000, 1_250);
    await eventually('B follows A', () => b.session.state.holder?.id === a.id && b.session.state.lastAnchor?.positionMs === 60_000);
    expect(b.session.state.holder?.label).toBe('Kitchen iPad');
    await w.clock.advance(4_000);
    const expected = 60_000 + 1_250 * 4_000 / 1_000;
    const o = await b.session.requestPlayback();
    if (o.kind !== 'play' || !o.start) throw new Error(`B: ${JSON.stringify(o)}`);
    expect(o.start.source).toEqual({ kind: 'passed', from: a.id });
    expect([o.start.positionMs, o.start.anchor.playing, o.start.anchor.ratePermille, o.start.projection?.errorBoundMs]).toEqual([expected, false, 1_250, 0]);
    // A paused exactly once, before its pass left the device, and published the stopped anchor first.
    expect(a.pauses).toEqual([{ kind: 'passed', to: { id: b.id, label: 'Car', isThisDevice: false } }]);
    expect(a.passSentAtPause).toEqual([false]);
    expect([a.session.state.localAnchor?.positionMs, a.session.state.localAnchor?.playing]).toEqual([expected, false]);
    expect([a.holds, b.holds]).toEqual([false, true]);
    await eventually('A follows B', () => a.session.state.holder?.id === b.id && a.session.state.lastAnchor?.playing === true);
    expect(a.session.state.lastAnchor?.positionMs).toBe(expected);
    await w.clock.advance(2_000);
    expect([a.pauses.length, b.pauses.length]).toEqual([1, 0]);
    expect([a.session.state.writesPassiveProgress, b.session.state.writesPassiveProgress]).toEqual([false, true]);
    await close(a, b);
  });

  test('with never every ask is declined', async () => {
    const w = world();
    const a = await player(w, first, 'A', 'Kitchen iPad', { options: { handoffPolicy: 'never' } }); const b = await player(w, second, 'B', 'Car');
    await play(a, 0);
    await eventually('B follows A', () => b.session.state.holder?.id === a.id);
    expect((await b.session.requestPlayback()).kind).toBe('declined');
    expect([a.holds, a.pauses.length, b.pauses.length, b.holds]).toEqual([true, 0, 0, false]);
    await close(a, b);
  });

  // Lapse and take

  test('a lapsed holder is taken over from its last anchor, projected', async () => {
    const w = world();
    const a = await player(w, first, 'A', 'Kitchen iPad'); const b = await player(w, second, 'B', 'Car');
    await play(a, 100_000, 1_500);
    const published = a.session.state.localAnchor!;
    await eventually('B measured its offset to A', () => b.session.offsetForTests(a.id) !== undefined && published.equals(b.session.state.lastAnchor));
    expect(b.session.offsetForTests(a.id)?.offset).toBe(0);
    a.session.close();
    await w.clock.advance(2_000);
    expect(b.session.state.holderLapsed).toBe(true);
    const o = await b.session.requestPlayback();
    if (o.kind !== 'play' || !o.start) throw new Error(`B: ${JSON.stringify(o)}`);
    expect(o.start.source).toEqual({ kind: 'taken', from: a.id });
    const elapsed = w.clock.mono - published.at;
    expect(o.start.positionMs).toBe(100_000 + Math.floor(1_500 * elapsed / 1_000));
    expect(o.start.projection?.capped).toBe(false);
    expect([b.holds, b.pauses.length]).toEqual([true, 0]);
    // The take carried the anchor re-stamped on B's clock: what B publishes keeps A's trajectory.
    expect([b.session.state.lastAnchor?.at, b.session.state.lastAnchor?.playing]).toEqual([w.clock.mono, true]);
    await close(b);
  });

  test('an anchor older than the limit is projected only to the limit', async () => {
    const w = world();
    const a = await player(w, first, 'A', 'Kitchen iPad'); const b = await player(w, second, 'B', 'Car');
    await play(a, 0);
    await eventually('B follows', () => b.session.offsetForTests(a.id) !== undefined && b.session.state.lastAnchor?.playing === true);
    a.session.close();
    await w.clock.advance(120_000);
    const o = await b.session.requestPlayback();
    if (o.kind !== 'play' || !o.start) throw new Error('B did not take');
    // The fast policy's holderTimeoutMs is 1,500: the default limit is 61,500 ms.
    expect([o.start.projection?.capped, o.start.positionMs]).toEqual([true, 61_500]);
    await close(b);
  });

  // Restart

  test('a restarted holder is gated, then retakes with the anchor it kept', async () => {
    const w = world();
    const store = new MemoryClaimStore();
    const a = await player(w, first, 'A', 'Kitchen iPad', { store }); const b = await player(w, second, 'B', 'Car');
    await play(a, 5_000);
    const kept = a.session.state.localAnchor!;
    a.session.close();
    await settle();
    const again = await player(w, first, 'A2', 'Kitchen iPad', { store, options: { restoredAnchor: kept } });
    expect([again.holds, again.session.state.gated]).toEqual([true, true]);
    const before = again.sent('msg');
    await w.clock.advance(400);
    await eventually('A retakes', () => !again.session.state.gated && again.holds);
    expect(again.pauses).toEqual([]);
    expect(again.sent('msg')).toBeGreaterThan(before);
    await eventually('B follows the re-stamped anchor', () => {
      const l = b.session.state.lastAnchor;
      return !!l && l.at > kept.at && l.playing && l.positionMs === kept.positionMs + (l.at - kept.at);
    });
    await close(again, b);
  });

  test('a restarted holder that was taken over yields and is told to pause once', async () => {
    const w = world();
    const store = new MemoryClaimStore();
    const a = await player(w, first, 'A', 'Kitchen iPad', { store }); const b = await player(w, second, 'B', 'Car');
    await play(a, 5_000);
    const kept = a.session.state.localAnchor!;
    a.session.close();
    await w.clock.advance(2_000);
    expect((await b.session.requestPlayback()).kind).toBe('play');
    const again = await player(w, first, 'A2', 'Kitchen iPad', { store, options: { restoredAnchor: kept } });
    await w.clock.advance(400);
    await eventually('A yields', () => !again.holds && again.session.state.holder?.id === b.id);
    expect(again.pauses.length).toBe(1);
    expect(again.pauses[0]?.kind === 'displaced' && again.pauses[0].by?.id).toBe(b.id);
    await w.clock.advance(2_000);
    expect([again.pauses.length, b.holds, b.pauses.length]).toEqual([1, true, 0]);
    // B is told what A held when it was displaced.
    await eventually('B hears A\'s state', () => b.events.some(e => e.type === 'otherState' && e.from.id === a.id));
    await close(again, b);
  });

  // Races

  test('two devices pressing Play at once end with one holder, and the other pauses once', async () => {
    const w = world();
    const a = await player(w, first, 'A', 'Kitchen iPad'); const b = await player(w, second, 'B', 'Car');
    const [oa, ob] = await Promise.all([a.session.requestPlayback(), b.session.requestPlayback()]);
    await settle();
    await w.clock.advance(1_000);
    expect([a.holds, b.holds].filter(Boolean).length).toBe(1);
    const loser = a.holds ? b : a; const winner = a.holds ? a : b;
    expect([loser.pauses.length, winner.pauses.length]).toEqual([1, 0]);
    expect(loser.pauses[0]?.kind === 'displaced' && loser.pauses[0].by?.id).toBe(winner.id);
    expect([oa.kind, ob.kind]).toEqual(['play', 'play']);
    expect([loser.session.state.holder?.id, winner.session.state.holder?.id]).toEqual([winner.id, winner.id]);
    await close(a, b);
  });

  // A seek and rate change on A at every point around B's request: before it is admitted, while the ask is in flight,
  // while the pass is being written, after it. B always starts from exactly the anchor A stopped at, A publishes
  // nothing after its final anchor, and A pauses once.
  for (const yields of [0, 1, 2, 3, 5, 8, 13, 50, 200]) {
    test(`a seek or rate change racing the ask never splits the position (${yields} yields)`, async () => {
      const w = world();
      const a = await player(w, first, 'A', 'Kitchen iPad'); const b = await player(w, second, 'B', 'Car');
      await play(a, 1_000);
      await eventually('B follows A', () => b.session.state.holder?.id === a.id);
      await w.clock.advance(500);
      const before = a.sent('msg');
      const asking = b.session.requestPlayback();
      for (let i = 0; i < yields; i++) await Promise.resolve();
      try { a.session.update({ episode: 'ep-1', show: 'show-1', positionMs: 300_000, ratePermille: 1_500, playing: true }); } catch { /* refused: not this test's concern */ }
      const o = await asking;
      if (o.kind !== 'play' || !o.start) throw new Error('B did not get the pass');
      await settle();
      await w.clock.advance(1_000);
      const stopped = o.start.anchor;
      expect([a.pauses.length, a.holds, b.holds]).toEqual([1, false, true]);
      expect([o.start.positionMs, stopped.playing, o.start.source.kind]).toEqual([stopped.positionMs, false, 'passed']);
      const seekFirst = stopped.positionMs === 300_000;
      expect(seekFirst ? stopped.ratePermille === 1_500 : stopped.positionMs === 1_500 && stopped.ratePermille === 1_000).toBe(true);
      expect(a.sent('msg')).toBe(before + (seekFirst ? 2 : 1));
      expect(b.session.state.lastAnchor?.positionMs).toBe(stopped.positionMs);
      await close(a, b);
    });
  }

  test('a pass the core refuses leaves the holder paused and holding, and says so', async () => {
    const w = world();
    const { a, b } = await silentHolder(w, { from: 10_000 });
    const asking = b.session.requestPlayback();
    await eventually('A is asked', () => a.asked());
    await b.session.leave();
    await asking;
    await settle();
    expect(a.session.passForTests(b.id)).toBe(true);
    await eventually('A hears the refusal', () => a.events.some(e => e.type === 'passFailed'));
    expect([a.pauses.length, a.holds, a.session.state.localAnchor?.playing, a.session.state.localAnchor?.positionMs]).toEqual([1, true, false, 10_000]);
    await close(a);
  });

  // Reading the player at the handover

  /** A player the test drives: what it reads, and whether the app had been told to pause when it was read. */
  function provide(p: Player, reading: NowPlayingPlayback | undefined, slow?: { release?: () => void }): boolean[] {
    const readsAfterPause: boolean[] = [];
    p.session.positionProvider = () => {
      readsAfterPause.push(p.pauses.length > 0);
      if (slow) return new Promise(resolve => { slow.release = () => resolve(reading); });
      return reading;
    };
    return readsAfterPause;
  }

  test('the final anchor is the player\'s reading, taken after the pause', async () => {
    const w = world();
    const a = await player(w, first, 'A', 'Kitchen iPad'); const b = await player(w, second, 'B', 'Car');
    await play(a, 60_000);
    await eventually('B follows A', () => b.session.state.holder?.id === a.id);
    const reads = provide(a, { episode: 'ep-1', show: 'show-1', positionMs: 123_456, ratePermille: 1_000, playing: false });
    const o = await b.session.requestPlayback();
    expect([o.kind === 'play' && o.start?.positionMs, anchorOf(o)?.playing]).toEqual([123_456, false]);
    expect(reads).toEqual([true]);
    expect([a.session.state.lastStop, a.passSentAtPause, a.session.state.localAnchor?.positionMs]).toEqual([{ kind: 'player' }, [false], 123_456]);
    await close(a, b);
  });

  test('a rate above one with a stale update passes the player\'s position, not the projection', async () => {
    const w = world();
    const a = await player(w, first, 'A', 'Kitchen iPad'); const b = await player(w, second, 'B', 'Car');
    await play(a, 1_000);
    await eventually('B follows A', () => b.session.state.holder?.id === a.id);
    await w.clock.advance(20_000);
    provide(a, { episode: 'ep-1', show: 'show-1', positionMs: 41_000, ratePermille: 2_000, playing: true });
    const o = await b.session.requestPlayback();
    expect([o.kind === 'play' && o.start?.positionMs, anchorOf(o)?.ratePermille, anchorOf(o)?.playing]).toEqual([41_000, 2_000, false]);
    await close(a, b);
  });

  test('a provider slower than its timeout falls back to the last update and says so', async () => {
    const w = world();
    const a = await player(w, first, 'A', 'Kitchen iPad'); const b = await player(w, second, 'B', 'Car');
    await play(a, 5_000);
    await eventually('B follows A', () => b.session.state.holder?.id === a.id);
    await w.clock.advance(1_000);
    const slow: { release?: () => void } = {};
    provide(a, { episode: 'ep-1', show: 'show-1', positionMs: 999_999, playing: false }, slow);
    const asking = b.session.requestPlayback();
    await eventually('A reads its player', () => slow.release !== undefined);
    // The fast policy's askTimeoutMs is 300: the provider gets 75 ms.
    await w.clock.advance(75);
    const o = await asking;
    expect([o.kind === 'play' && o.start?.positionMs, a.session.state.lastStop]).toEqual([6_000, { kind: 'lastUpdate', fallback: 'timedOut' }]);
    slow.release?.();
    await settle();
    expect([a.session.state.localAnchor?.positionMs, a.pauses.length]).toEqual([6_000, 1]);
    await close(a, b);
  });

  test('a provider with nothing loaded falls back to the last update', async () => {
    const w = world();
    const a = await player(w, first, 'A', 'Kitchen iPad'); const b = await player(w, second, 'B', 'Car');
    await play(a, 5_000);
    await eventually('B follows A', () => b.session.state.holder?.id === a.id);
    const reads = provide(a, undefined);
    const o = await b.session.requestPlayback();
    expect([o.kind === 'play' && o.start?.positionMs, a.session.state.lastStop, reads]).toEqual([5_000, { kind: 'lastUpdate', fallback: 'nothingLoaded' }, [true]]);
    await close(a, b);
  });

  test('leaving reads the player and leaves the stopped position behind', async () => {
    const w = world();
    const a = await player(w, first, 'A', 'Kitchen iPad'); const b = await player(w, second, 'B', 'Car');
    await play(a, 5_000);
    await eventually('B follows A', () => b.session.state.holder?.id === a.id);
    const reads = provide(a, { episode: 'ep-1', show: 'show-1', positionMs: 7_777, playing: false });
    await a.session.leave();
    expect([a.pauses, reads, a.session.state.lastStop]).toEqual([[{ kind: 'ended' }], [true], { kind: 'player' }]);
    await eventually('B has A\'s stopped position', () => b.session.state.lastAnchor?.positionMs === 7_777 && b.session.state.lastAnchor.playing === false);
    await close(b);
  });

  test('a request on the holder while its pass is in flight waits for the pass, then asks the new holder', async () => {
    const w = world();
    const a = await player(w, first, 'A', 'Kitchen iPad'); const b = await player(w, second, 'B', 'Car');
    await play(a, 1_000);
    await eventually('B follows A', () => b.session.state.holder?.id === a.id);
    const slow: { release?: () => void } = {};
    provide(a, { episode: 'ep-1', show: 'show-1', positionMs: 1_200, playing: false }, slow);
    const bAsking = b.session.requestPlayback();
    await eventually('A reads its player', () => slow.release !== undefined);
    // A's user presses Play while A is passing: A must not ask itself.
    const aAsking = a.session.requestPlayback();
    await settle();
    expect(a.sent('ask')).toBe(0);
    slow.release?.();
    const ob = await bAsking;
    expect(ob.kind === 'play' && ob.start?.positionMs).toBe(1_200);
    // Then an ordinary request: A asks B, and B (automatic) passes back.
    const oa = await aAsking;
    expect(oa.kind === 'play' && oa.start?.source).toEqual({ kind: 'passed', from: b.id });
    expect([a.pauses.length, b.pauses.length, a.holds, b.holds]).toEqual([1, 1, true, false]);
    await close(a, b);
  });

  test('the pause is reported once per loss of the role', async () => {
    const w = world();
    const a = await player(w, first, 'A', 'Kitchen iPad'); const b = await player(w, second, 'B', 'Car');
    await play(a, 0);
    await eventually('B follows A', () => b.session.state.holder?.id === a.id);
    expect((await b.session.requestPlayback()).kind).toBe('play');
    await eventually('A follows B', () => a.session.state.holder?.id === b.id);
    expect((await a.session.requestPlayback()).kind).toBe('play');
    await eventually('B follows A', () => b.session.state.holder?.id === a.id);
    expect((await b.session.requestPlayback()).kind).toBe('play');
    await w.clock.advance(3_000);
    expect([a.pauses.length, b.pauses.length]).toEqual([2, 1]);
    expect(a.pauses.every(p => p.kind === 'passed')).toBe(true);
    await close(a, b);
  });

  // Closing, leaving, cancelling and deadlines

  test('closing while holding pauses once and no longer reports the role', async () => {
    const w = world();
    const a = await player(w, first, 'A', 'Kitchen iPad'); const b = await player(w, second, 'B', 'Car');
    await play(a, 0);
    a.session.close();
    expect([a.pauses, a.session.state.isHolder, a.session.state.availability]).toEqual([[{ kind: 'ended' }], false, { kind: 'unavailable', reason: { kind: 'closed' } }]);
    a.session.close();
    await w.clock.advance(1_000);
    expect(a.pauses.length).toBe(1);
    await close(b);
  });

  test('leaving while holding pauses once and releases the cell', async () => {
    const w = world();
    const a = await player(w, first, 'A', 'Kitchen iPad'); const b = await player(w, second, 'B', 'Car');
    await play(a, 0);
    await eventually('B follows A', () => b.session.state.holder?.id === a.id);
    await a.session.leave();
    expect([a.pauses, a.session.state.isHolder]).toEqual([[{ kind: 'ended' }], false]);
    await eventually('B\'s core sees nobody holding', () => b.session.cellForTests?.state.holder === undefined);
    await eventually('B sees nobody holding', () => b.session.state.holder === undefined);
    await w.clock.advance(1_000);
    expect(a.pauses.length).toBe(1);
    await close(b);
  });

  test('closing while an ask is unanswered pauses once; the asker then takes', async () => {
    const w = world();
    const { a, b } = await silentHolder(w);
    const asking = b.session.requestPlayback();
    await eventually('A is asked', () => a.asked());
    a.session.close();
    expect([a.pauses, a.session.passForTests(b.id)]).toEqual([[{ kind: 'ended' }], false]);
    await w.clock.advance(2_000);
    expect((await asking).kind).toBe('play');
    expect(a.pauses.length).toBe(1);
    await close(b);
  });

  test('closing while requesting answers every waiting caller', async () => {
    const w = world();
    const { a, b } = await silentHolder(w);
    const waiting = [b.session.requestPlayback(), b.session.requestPlayback()];
    await eventually('A is asked', () => a.asked() && b.session.state.requesting);
    b.session.close();
    for (const o of await Promise.all(waiting)) expect(o.kind === 'playLocally' && o.reason.kind).toBe('closed');
    expect([b.pauses.length, b.session.state.requesting]).toEqual([0, false]);
    await close(a);
  });

  test('aborting a caller\'s signal answers cancelled for that caller only', async () => {
    const w = world();
    const { a, b } = await silentHolder(w);
    const controller = new AbortController();
    const firstCaller = b.session.requestPlayback({ signal: controller.signal });
    const secondCaller = b.session.requestPlayback();
    await eventually('A is asked', () => a.asked() && b.session.state.requesting);
    controller.abort();
    expect(await firstCaller).toEqual({ kind: 'cancelled' });
    expect(b.session.state.requesting).toBe(true);
    expect(await b.session.requestPlayback({ signal: AbortSignal.abort() })).toEqual({ kind: 'cancelled' });
    expect(a.session.passForTests(b.id)).toBe(true);
    expect((await secondCaller).kind).toBe('play');
    await close(a, b);
  });

  test('a holder that never answers ends the request at its deadline without being displaced', async () => {
    const w = world();
    const { a, b } = await silentHolder(w);
    const outcomes: NowPlayingRequestOutcome[] = [];
    void b.session.requestPlayback().then(o => outcomes.push(o));
    await eventually('A is asked', () => a.asked());
    // holderTimeoutMs 1,500 + 2 × askTimeoutMs 300 = 2,100 ms; the holder keeps being heard, so B never takes.
    await w.clock.advance(2_000);
    expect([b.session.state.requesting, b.holds]).toEqual([true, false]);
    await w.clock.advance(200);
    await eventually('B is answered', () => outcomes.length === 1);
    const o = outcomes[0]!;
    expect([o.kind === 'playLocally' && o.reason.kind, anchorOf(o)?.episode, a.holds, b.holds, a.pauses.length]).toEqual(['noAnswer', 'ep-1', true, false, 0]);
    // The accepted fail-safe: both play until frames settle it. Nothing else changes while A stays reachable.
    await w.clock.advance(3_000);
    expect([a.holds, b.holds, a.pauses.length, b.pauses.length]).toEqual([true, false, 0, 0]);
    await close(a, b);
  });

  test('the deadline is configurable', async () => {
    const w = world();
    const { a, b } = await silentHolder(w, { b: { requestTimeoutMs: 500 } });
    const outcomes: NowPlayingRequestOutcome[] = [];
    void b.session.requestPlayback().then(o => outcomes.push(o));
    await eventually('A is asked', () => a.asked());
    await w.clock.advance(600);
    await eventually('B is answered', () => outcomes.length === 1);
    expect(outcomes[0]?.kind === 'playLocally' && outcomes[0].reason.kind).toBe('noAnswer');
    await close(a, b);
  });

  test('a cell that fails during a request answers playLocally', async () => {
    const w = world();
    const store = new TestStore(undefined, (run, ms) => { w.clock.setTimer(run, ms); });
    const { a, b } = await silentHolder(w, { storeB: store });
    const asking = b.session.requestPlayback();
    await eventually('A is asked', () => a.asked());
    store.fenceFailures = 100;
    await w.clock.advance(100 * 4);
    const o = await asking;
    expect(o.kind === 'playLocally' && o.reason).toEqual({ kind: 'cellFailed', reason: 'store' });
    expect(b.pauses.length).toBe(0);
    await close(a, b);
  });

  test('a pass after the request was cancelled leaves this device paused at the passed position', async () => {
    const w = world();
    const { a, b } = await silentHolder(w, { from: 20_000 });
    const asking = b.session.requestPlayback();
    await eventually('A is asked', () => a.asked());
    b.session.cancelRequest();
    expect(await asking).toEqual({ kind: 'cancelled' });
    b.session.update({ episode: 'ep-9', show: 'show-1', positionMs: 5, playing: true });
    await w.clock.advance(100);
    expect(a.session.passForTests(b.id)).toBe(true);
    await eventually('B holds', () => b.holds);
    const mine = b.session.state.localAnchor!;
    expect([mine.episode, mine.positionMs, mine.playing]).toEqual(['ep-1', 20_100, false]);
    await eventually('A follows B\'s paused anchor', () => mine.equals(a.session.state.lastAnchor));
    await close(a, b);
  });

  test('an asker told to play locally that later holds publishes its own playback, and the old holder pauses', async () => {
    const w = world();
    const { a, b } = await silentHolder(w, { from: 20_000 });
    const outcomes: NowPlayingRequestOutcome[] = [];
    void b.session.requestPlayback().then(o => outcomes.push(o));
    await eventually('A is asked', () => a.asked());
    await w.clock.advance(2_200);
    await eventually('B is answered', () => outcomes.length === 1);
    expect(outcomes[0]?.kind === 'playLocally' && outcomes[0].reason.kind).toBe('noAnswer');
    b.session.update({ episode: 'ep-9', show: 'show-1', positionMs: 5, playing: true });
    expect(a.session.passForTests(b.id)).toBe(true);
    await eventually('B holds', () => b.holds);
    const mine = b.session.state.localAnchor!;
    expect([mine.episode, mine.playing]).toEqual(['ep-9', true]);
    await eventually('A follows B\'s own playback', () => a.session.state.lastAnchor?.episode === 'ep-9');
    expect([a.pauses.length, a.holds, b.pauses.length]).toEqual([1, false, 0]);
    await close(a, b);
  });

  /** A member approved with narrowed terms, on an account of its own that declares `listening.podcasts` and `notes`. */
  async function member(terms: string): Promise<{ owner: Device; device: Device }> {
    const owner = await Device.make({ namespaces: [NS, 'notes'] });
    await owner.session.create();
    const device = await Device.make({ medium: owner.medium, namespaces: [NS, 'notes'] });
    await device.session.restore();
    await approveByScan(device.session, owner.session, terms);
    await device.session.refresh();
    if (device.session.phase.kind !== 'ready') throw new Error(device.describe());
    return { owner, device };
  }

  test('a member that may only read follows but plays locally', async () => {
    const w = world();
    const { owner, device } = await member(`{"records":[{"namespace":"${NS}","access":"read"},{"namespace":"notes","access":"write"}]}`);
    try {
      const r = await player(w, device, 'R', 'Reader');
      expect(r.session.state.availability).toEqual({ kind: 'unavailable', reason: { kind: 'readOnly' } });
      const o = await r.session.requestPlayback();
      expect(o.kind === 'playLocally' && o.reason.kind).toBe('readOnly');
      expect([r.holds, r.pauses.length]).toEqual([false, 0]);
      await close(r);
    } finally { owner.close(); device.close(); }
  });

  test('a member without the namespace is not entitled and plays locally', async () => {
    const w = world();
    const { owner, device } = await member('{"records":[{"namespace":"notes","access":"write"}]}');
    try {
      const o = await player(w, device, 'O', 'Outsider');
      expect(o.session.state.availability).toEqual({ kind: 'unavailable', reason: { kind: 'notEntitled' } });
      const outcome = await o.session.requestPlayback();
      expect(outcome.kind === 'playLocally' && outcome.reason.kind).toBe('notEntitled');
      await close(o);
    } finally { owner.close(); device.close(); }
  });

  // Fail-safe

  test('with the stream down handoff is unavailable and local playback goes on', async () => {
    const w = world();
    const a = await player(w, first, 'A', 'Kitchen iPad'); const b = await player(w, second, 'B', 'Car');
    await play(a, 0);
    await eventually('B follows', () => b.session.state.lastAnchor?.playing === true);
    a.session.streamChanged(false); b.session.streamChanged(false);
    await eventually('both see the stream down', () => b.session.state.availability.kind === 'unavailable' && a.session.state.availability.kind === 'unavailable');
    expect(b.events.some(e => e.type === 'availabilityChanged' && e.availability.kind === 'unavailable' && e.availability.reason.kind === 'streamDown')).toBe(true);
    const o = await b.session.requestPlayback();
    expect([o.kind === 'playLocally' && o.reason.kind, anchorOf(o)?.positionMs, b.session.state.writesPassiveProgress]).toEqual(['streamDown', 0, true]);
    a.session.update({ episode: 'ep-2', show: 'show-1', positionMs: 9_000, playing: true });
    expect([a.holds, a.pauses.length, a.session.state.localAnchor?.episode]).toEqual([true, 0, 'ep-2']);
    a.session.streamChanged(true); b.session.streamChanged(true);
    await eventually('both available again', () => a.session.state.availability.kind === 'available' && b.session.state.availability.kind === 'available');
    await close(a, b);
  });

  test('a failed cell tells the holder to pause once, and local playback stays open', async () => {
    const w = world();
    const store = new TestStore(undefined, (run, ms) => { w.clock.setTimer(run, ms); });
    const a = await player(w, first, 'A', 'Kitchen iPad', { store });
    await play(a, 0);
    store.fenceFailures = 100;
    await w.clock.advance(400 * 4);
    await eventually('A failed', () => JSON.stringify(a.session.state.availability) === JSON.stringify({ kind: 'unavailable', reason: { kind: 'cellFailed', reason: 'store' } }));
    expect(a.pauses).toEqual([{ kind: 'failed', reason: 'store' }]);
    a.session.update({ episode: 'ep-1', show: 'show-1', positionMs: 1_000, playing: true });
    const o = await a.session.requestPlayback();
    expect(o.kind === 'playLocally' && o.reason).toEqual({ kind: 'cellFailed', reason: 'store' });
    await w.clock.advance(2_000);
    expect(a.pauses.length).toBe(1);
    await close(a);
  });

  test('a second instance of the app (another tab, one store) supersedes the first, which pauses', async () => {
    const w = world();
    const store = new MemoryClaimStore();
    const a = await player(w, first, 'A', 'Kitchen iPad', { store });
    await play(a, 0);
    const other = await player(w, first, 'A\'', 'Kitchen iPad', { store });
    await w.clock.advance(800);
    await eventually('A is superseded', () => JSON.stringify(a.session.state.availability) === JSON.stringify({ kind: 'unavailable', reason: { kind: 'cellFailed', reason: 'superseded' } }));
    expect(a.pauses).toEqual([{ kind: 'superseded' }]);
    await close(a, other);
  });

  test('a cell that cannot be joined reports why and never blocks playback', async () => {
    const w = world();
    const s = await NowPlayingSession.openWith({ member: 'm', clock: w.clock, streamLive: true, options: { label: 'Car' }, make: () => { throw new Error('no store'); } });
    expect(s.state.availability.kind === 'unavailable' && s.state.availability.reason.kind).toBe('couldNotJoin');
    s.update({ episode: 'ep-1', show: 'show-1', positionMs: 5, playing: true });
    const o = await s.requestPlayback();
    if (o.kind !== 'playLocally') throw new Error(o.kind);
    expect([o.reason.kind, o.start?.source, o.start?.positionMs]).toEqual(['couldNotJoin', { kind: 'local' }, 5]);
    s.close();
  });
});
