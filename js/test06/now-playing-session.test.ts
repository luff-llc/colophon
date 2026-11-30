// NowPlayingSession (the adapter and the core's machine together) over real endpoints of two members of a local
// account, an in-memory carrier and a manual clock with the fast policy, so lapses and gates are short. A holder that
// is reachable but whose app does not answer asks is played by a bare CellSession (the machine always answers).
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { accountOf, CellSession, MemoryClaimStore, SessionCellHost, type CellCarrier, type CellHostEvent, type CellHostOptions, type ClaimStore, type HostAccount, type StreamCell } from '../src/hosts/index.js';
import { TICK_RETRY_MS } from '../src/hosts/cell-host.js';
import { glue, init } from '../src/session/index.js';
import {
  decodeNowPlayingAnchor, NowPlayingSession, sameAnchor, type NowPlayingAnchor, type NowPlayingEvent, type NowPlayingOptions, type NowPlayingPauseReason,
  type NowPlayingPlayback, type NowPlayingRequestOutcome,
} from '../src/listening/index.js';
import { approveByScan, Device } from '../test05/support.ts';
import { ManualClock, RefusingEngine, settle, TestStore } from './fakes.ts';
import { anchorBytes } from './now-playing-bytes.ts';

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

/** One device: its session, the events it heard (with whether a `pass` had left the device at each `pause`), its host's log. */
class Player {
  readonly events: NowPlayingEvent[] = [];
  readonly passSentAtPause: boolean[] = [];
  constructor(readonly name: string, readonly session: NowPlayingSession, readonly log: CellHostEvent[]) {
    session.on(e => { this.events.push(e); if (e.type === 'pause') this.passSentAtPause.push(this.sent('pass') > 0); });
  }
  get id(): string { return this.session.member; }
  get pauses(): NowPlayingPauseReason[] { return this.events.flatMap(e => e.type === 'pause' ? [e.reason] : []); }
  sent(kind: string): number { return this.log.filter(e => e.type === 'sent' && e.kind === kind).length; }
  get holds(): boolean { return this.session.state.isHolder; }
  /** The offset this device's core measured to `peer` (its last `offsetChanged`). */
  offset(peer: string): { offset: number; error: number } | undefined {
    for (let i = this.log.length - 1; i >= 0; i--) {
      const e = this.log[i]!;
      if (e.type === 'session' && e.event.event === 'offsetChanged' && e.event.peer === peer) return { offset: e.event.offset as number, error: e.event.error as number };
    }
    return undefined;
  }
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
/** Beats every 100 ms, under `askTimeoutMs`: an asker that keeps hearing a silent holder keeps asking instead of taking. */
const chatty = (): string => policy({ beatMs: 100 });

interface World { clock: ManualClock; carrier: LoopCarrier }
const world = (): World => ({ clock: new ManualClock(), carrier: new LoopCarrier() });

async function player(w: World, device: Device, name: string, label: string, extra: { options?: Partial<NowPlayingOptions>; store?: ClaimStore; live?: boolean; account?: (inner: HostAccount) => HostAccount } = {}): Promise<Player> {
  const store = extra.store ?? new MemoryClaimStore();
  const inner = accountOf(device.session);
  const account = extra.account?.(inner) ?? inner;
  const log: CellHostEvent[] = [];
  const session = await NowPlayingSession.openWith({
    member: account.member, clock: w.clock, streamLive: extra.live ?? true,
    options: { label, cellPolicy: policy(), ...extra.options },
    make: () => ({ account, carrier: w.carrier.view(), namespace: '', cell: '', store }),
    openHost: (o, listener) => SessionCellHost.open(o, e => { log.push(e); listener(e); }),
  });
  await settle();
  return new Player(name, session, log);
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
const positionOf = (o: NowPlayingRequestOutcome): number | undefined => o.kind === 'play' || o.kind === 'playLocally' ? o.start?.positionMs : undefined;
async function play(a: Player, positionMs: number, ratePermille = 1_000): Promise<void> {
  const o = await a.session.requestPlayback();
  if (o.kind !== 'play') throw new Error(`${a.name} did not get the free cell: ${JSON.stringify(o)}`);
  a.session.update({ episode: 'ep-1', show: 'show-1', positionMs, ratePermille, playing: true });
  await settle();
}

/** A holder that is reachable but whose app never answers an ask: a bare cell that took and published. */
interface Silent { cell: CellSession; id: string; asked(): boolean; pass(to: string, positionMs: number): Promise<void> }
async function silentHolder(w: World, extra: { b?: Partial<NowPlayingOptions>; storeB?: ClaimStore; from?: number } = {}): Promise<{ a: Silent; b: Player }> {
  const account = accountOf(first.session);
  const asks: string[] = [];
  const options: CellHostOptions = { account, carrier: w.carrier.view(), namespace: NS, cell: 'now-playing', store: new MemoryClaimStore(), clock: w.clock, policy: chatty() };
  const cell = await CellSession.join(options);
  cell.events(e => { if (e.event === 'askReceived') asks.push(e.from); });
  const at = w.clock.mono;
  await cell.take(anchorBytes({ episode: 'ep-1', show: 'show-1', positionMs: extra.from ?? 0, ratePermille: 1_000, playing: true, at }));
  await eventually('the silent holder holds', () => cell.state.isHolder);
  const b = await player(w, second, 'B', 'Car', { options: { cellPolicy: chatty(), ...extra.b }, ...(extra.storeB ? { store: extra.storeB } : {}) });
  await eventually('B follows A', () => b.session.state.holder?.id === account.member);
  return {
    a: {
      cell, id: account.member, asked: () => asks.length > 0,
      pass: async (to, positionMs) => cell.pass(to, anchorBytes({ episode: 'ep-1', show: 'show-1', positionMs, ratePermille: 1_000, playing: false, at: w.clock.mono })),
    },
    b,
  };
}
const close = async (...players: Player[]): Promise<void> => { for (const p of players) p.session.close(); await settle(); };


describe('NowPlayingSession over real endpoints', () => {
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

  test('a lapsed holder is taken over from its last anchor, projected', async () => {
    const w = world();
    const a = await player(w, first, 'A', 'Kitchen iPad'); const b = await player(w, second, 'B', 'Car');
    await play(a, 100_000, 1_500);
    const published = a.session.state.localAnchor!;
    await eventually('B measured its offset to A', () => b.offset(a.id) !== undefined && sameAnchor(b.session.state.lastAnchor, published));
    expect(b.offset(a.id)?.offset).toBe(0);
    a.session.close();
    await w.clock.advance(2_000);
    expect(b.session.state.holderLapsed).toBe(true);
    const o = await b.session.requestPlayback();
    if (o.kind !== 'play' || !o.start) throw new Error(`B: ${JSON.stringify(o)}`);
    expect(o.start.source).toEqual({ kind: 'taken', from: a.id });
    const elapsed = w.clock.mono - published.at;
    expect(o.start.positionMs).toBe(100_000 + Math.floor(1_500 * elapsed / 1_000));
    expect([b.holds, b.pauses.length, b.session.state.lastAnchor?.playing]).toEqual([true, 0, true]);
    await close(b);
  });

  test('an anchor older than the limit is projected only to the limit', async () => {
    const w = world();
    const a = await player(w, first, 'A', 'Kitchen iPad'); const b = await player(w, second, 'B', 'Car');
    await play(a, 0);
    await eventually('B follows', () => b.offset(a.id) !== undefined && b.session.state.lastAnchor?.playing === true);
    a.session.close();
    await w.clock.advance(120_000);
    const o = await b.session.requestPlayback();
    if (o.kind !== 'play' || !o.start) throw new Error('B did not take');
    expect([o.start.projection?.capped, o.start.positionMs]).toEqual([true, 61_500]);
    await close(b);
  });

  test('a restarted holder is gated, then retakes with the anchor it kept', async () => {
    const w = world();
    const store = new MemoryClaimStore();
    const a = await player(w, first, 'A', 'Kitchen iPad', { store }); const b = await player(w, second, 'B', 'Car');
    await play(a, 5_000);
    const keptBytes = a.session.keptAnchor()!;
    const kept = decodeNowPlayingAnchor(keptBytes);
    a.session.close();
    await settle();
    const again = await player(w, first, 'A2', 'Kitchen iPad', { store, options: { restoredAnchor: keptBytes } });
    await eventually('A is gated', () => again.holds && again.session.state.gated);
    await w.clock.advance(400);
    await eventually('A retakes', () => !again.session.state.gated && again.holds);
    expect(again.pauses).toEqual([]);
    expect(again.sent('msg')).toBeGreaterThan(0);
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
    const kept = a.session.keptAnchor()!;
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
    await eventually('B hears A\'s state', () => b.events.some(e => e.type === 'otherState' && e.from.id === a.id));
    await close(again, b);
  });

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
    await close(a, b);
  });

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
      a.session.update({ episode: 'ep-1', show: 'show-1', positionMs: 300_000, ratePermille: 1_500, playing: true });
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
    expect([positionOf(o), anchorOf(o)?.playing, reads]).toEqual([123_456, false, [true]]);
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
    expect([positionOf(o), anchorOf(o)?.ratePermille, anchorOf(o)?.playing]).toEqual([41_000, 2_000, false]);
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
    expect([positionOf(o), a.session.state.lastStop]).toEqual([6_000, { kind: 'lastUpdate', fallback: 'timedOut' }]);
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
    expect([positionOf(o), a.session.state.lastStop, reads]).toEqual([5_000, { kind: 'lastUpdate', fallback: 'nothingLoaded' }, [true]]);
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
    await eventually('B sees nobody holding', () => b.session.state.holder === undefined);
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
    const aAsking = a.session.requestPlayback();
    await settle();
    expect(a.sent('ask')).toBe(0);
    slow.release?.();
    expect(positionOf(await bAsking)).toBe(1_200);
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

  test('closing while holding pauses once and no longer reports the role', async () => {
    const w = world();
    const a = await player(w, first, 'A', 'Kitchen iPad');
    await play(a, 0);
    a.session.close();
    // The pause comes inside the call; the state follows once the step's effects have finished.
    expect(a.pauses).toEqual([{ kind: 'ended' }]);
    await eventually('A shows it closed', () => !a.session.state.isHolder && a.session.state.availability.kind === 'unavailable');
    expect(a.session.state.availability).toEqual({ kind: 'unavailable', reason: { kind: 'closed' } });
    a.session.close();
    await w.clock.advance(1_000);
    expect(a.pauses.length).toBe(1);
  });

  test('closing while requesting answers every waiting caller', async () => {
    const w = world();
    const { a, b } = await silentHolder(w);
    const waiting = [b.session.requestPlayback(), b.session.requestPlayback()];
    await eventually('A is asked', () => a.asked() && b.session.state.requesting);
    b.session.close();
    for (const o of await Promise.all(waiting)) expect(o.kind === 'playLocally' && o.reason.kind).toBe('closed');
    await eventually('B is no longer requesting', () => !b.session.state.requesting);
    expect(b.pauses.length).toBe(0);
    a.cell.close();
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
    await a.pass(b.id, 0);
    expect((await secondCaller).kind).toBe('play');
    await close(b); a.cell.close();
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
    expect([o.kind === 'playLocally' && o.reason.kind, anchorOf(o)?.episode, a.cell.state.isHolder, b.holds]).toEqual(['noAnswer', 'ep-1', true, false]);
    await w.clock.advance(3_000);
    expect([a.cell.state.isHolder, b.holds, b.pauses.length]).toEqual([true, false, 0]);
    await close(b); a.cell.close();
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
    await close(b); a.cell.close();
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
    await close(b); a.cell.close();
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
    await a.pass(b.id, 20_100);
    await eventually('B holds', () => b.holds);
    const mine = b.session.state.localAnchor!;
    expect([mine.episode, mine.positionMs, mine.playing]).toEqual(['ep-1', 20_100, false]);
    await close(b); a.cell.close();
  });

  test('an asker told to play locally that later holds publishes its own playback, and the old holder yields', async () => {
    const w = world();
    const { a, b } = await silentHolder(w, { from: 20_000 });
    const outcomes: NowPlayingRequestOutcome[] = [];
    void b.session.requestPlayback().then(o => outcomes.push(o));
    await eventually('A is asked', () => a.asked());
    await w.clock.advance(2_200);
    await eventually('B is answered', () => outcomes.length === 1);
    expect(outcomes[0]?.kind === 'playLocally' && outcomes[0].reason.kind).toBe('noAnswer');
    b.session.update({ episode: 'ep-9', show: 'show-1', positionMs: 5, playing: true });
    await a.pass(b.id, 20_000);
    await eventually('B holds', () => b.holds);
    const mine = b.session.state.localAnchor!;
    expect([mine.episode, mine.playing]).toEqual(['ep-9', true]);
    await eventually('A sees B\'s own playback', () => {
      const s = a.cell.state.state;
      return !!s && decodeNowPlayingAnchor(s).episode === 'ep-9';
    });
    expect([a.cell.state.isHolder, b.pauses.length]).toEqual([false, 0]);
    await close(b); a.cell.close();
  });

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
      await eventually('read-only', () => JSON.stringify(r.session.state.availability) === JSON.stringify({ kind: 'unavailable', reason: { kind: 'readOnly' } }));
      const o = await r.session.requestPlayback();
      expect([o.kind === 'playLocally' && o.reason.kind, r.holds, r.pauses.length]).toEqual(['readOnly', false, 0]);
      await close(r);
    } finally { owner.close(); device.close(); }
  });

  test('a member without the namespace is not entitled and plays locally', async () => {
    const w = world();
    const { owner, device } = await member('{"records":[{"namespace":"notes","access":"write"}]}');
    try {
      const o = await player(w, device, 'O', 'Outsider');
      await eventually('not entitled', () => JSON.stringify(o.session.state.availability) === JSON.stringify({ kind: 'unavailable', reason: { kind: 'notEntitled' } }));
      const outcome = await o.session.requestPlayback();
      expect(outcome.kind === 'playLocally' && outcome.reason.kind).toBe('notEntitled');
      await close(o);
    } finally { owner.close(); device.close(); }
  });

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
    await eventually('A keeps its own playback', () => a.session.state.localAnchor?.episode === 'ep-2');
    expect([a.holds, a.pauses.length]).toEqual([true, 0]);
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
    const s = await NowPlayingSession.openWith({ member: 'c'.repeat(64), clock: w.clock, streamLive: true, options: { label: 'Car' }, make: () => { throw new Error('no store'); } });
    await settle();
    expect(s.state.availability.kind === 'unavailable' && s.state.availability.reason.kind).toBe('couldNotJoin');
    s.update({ episode: 'ep-1', show: 'show-1', positionMs: 5, playing: true });
    const o = await s.requestPlayback();
    if (o.kind !== 'playLocally') throw new Error(o.kind);
    expect([o.reason.kind, o.start?.source, o.start?.positionMs]).toEqual(['couldNotJoin', { kind: 'local' }, 5]);
    s.close();
  });

  test('a holder whose engine refuses every input fails closed within a bound and pauses once', async () => {
    const w = world();
    let engine: RefusingEngine | undefined;
    const a = await player(w, first, 'A', 'Kitchen iPad', { account: inner => (engine = new RefusingEngine(inner)) });
    const b = await player(w, second, 'B', 'Car');
    await play(a, 10_000);
    await eventually('B follows A', () => b.session.state.holder?.id === a.id);
    engine!.refusing = true;
    // The beat is 400 ms: the first refused tick comes within one beat, then one retry a second until the third.
    const bound = 400 + 2 * TICK_RETRY_MS + 200;
    for (let t = 0; t < bound && a.pauses.length === 0; t += 100) { await w.clock.advance(100); await settle(1); }
    expect(a.pauses).toEqual([{ kind: 'failed', reason: 'engine' }]);
    expect(a.log.some(e => e.type === 'failed' && e.reason === 'engine')).toBe(true);
    expect(a.holds).toBe(false);
    // A never claims the cell again; B takes it once A has lapsed to it.
    await w.clock.advance(2_000); await settle();
    const o = await b.session.requestPlayback();
    expect(o.kind).toBe('play');
    await w.clock.advance(2_000); await settle();
    expect([b.holds, a.holds, a.pauses.length]).toEqual([true, false, 1]);
    await close(a, b);
  });

  test('a session locked by the app suspends the host, and its ticks resume after the unlock', async () => {
    const w = world();
    let engine: RefusingEngine | undefined;
    const a = await player(w, first, 'A', 'Kitchen iPad', { account: inner => (engine = new RefusingEngine(inner)) });
    await play(a, 10_000);
    engine!.refusing = true; engine!.sessionLocked = true;
    for (let i = 0; i < 100; i++) await w.clock.advance(100);
    await settle();
    expect([a.pauses.length, a.holds, a.log.some(e => e.type === 'failed')]).toEqual([0, true, false]);
    // Unlocked: with no other input, the retried tick runs the endpoint again within one retry, and A beats.
    engine!.refusing = false; engine!.sessionLocked = false;
    const beats = a.sent('beat');
    await w.clock.advance(TICK_RETRY_MS + 100); await settle();
    expect(a.sent('beat')).toBeGreaterThan(beats);
    expect([a.pauses.length, a.holds]).toEqual([0, true]);
    await close(a);
  });

  test('a take whose acknowledgement a locked engine refused ends with one holder and at most one pause', async () => {
    const w = world();
    let engine: RefusingEngine | undefined;
    const storeA = new TestStore(undefined, (run, ms) => { w.clock.setTimer(run, ms); });
    const a = await player(w, first, 'A', 'Kitchen iPad', { store: storeA, account: inner => (engine = new RefusingEngine(inner)) });
    const b = await player(w, second, 'B', 'Car');
    // A presses Play; its take's write is outstanding when the app locks, and completes while it is locked.
    storeA.hold = true;
    const requestA = a.session.requestPlayback();
    await settle();
    engine!.refusing = true; engine!.sessionLocked = true;
    storeA.release(); await settle();
    // B presses Play meanwhile and takes.
    const o = await b.session.requestPlayback();
    expect(o.kind).toBe('play');
    for (let i = 0; i < 5; i++) await w.clock.advance(1_000);
    // A unlocks: its kept acknowledgement is delivered, and the two settle on one holder.
    engine!.refusing = false; engine!.sessionLocked = false;
    for (let i = 0; i < 10; i++) await w.clock.advance(1_000);
    // A's request ends in play, or in playLocally once its request timed out while it was locked: A plays either way.
    expect(['play', 'playLocally']).toContain((await requestA).kind);
    // Both took the free cell at term 1: the claims order by holder (§S4), so the greater member ID keeps the role and
    // the other device is told to pause, once (displaced by the winner).
    const [winner, loser] = a.id > b.id ? [a, b] : [b, a];
    expect([winner.holds, loser.holds]).toEqual([true, false]);
    expect([a.session.state.holder?.id, b.session.state.holder?.id]).toEqual([winner.id, winner.id]);
    expect(winner.pauses).toEqual([]);
    expect(loser.pauses.length).toBe(1);
    expect(loser.pauses[0]).toMatchObject({ kind: 'displaced' });
    await close(a, b);
  });
});
