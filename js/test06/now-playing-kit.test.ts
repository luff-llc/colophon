// NowPlayingSession against a scripted cell and a manual clock: what the kit adds to the cell, tested without the wasm
// module. The test plays the core's part (its events and state) and checks every command the kit admits, in order.
// The same transitions run against real endpoints in now-playing-session.test.ts.
import { describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { attachNowPlayingLifecycle, NowPlayingAnchor, type NowPlayingEvent, type NowPlayingRequestOutcome } from '../src/listening/index.js';
import { claim, FAST, ManualClock, ME, OTHER, rig, settle, text, type Rig } from './now-playing-fakes.ts';

const anchor = (positionMs: number, at: number, extra: Partial<{ ratePermille: number; playing: boolean; episode: string }> = {}): NowPlayingAnchor =>
  new NowPlayingAnchor({ episode: extra.episode ?? 'ep-1', show: 'show-1', positionMs, ratePermille: extra.ratePermille ?? 1_000, playing: extra.playing ?? true, at });
const pauseKinds = (r: Rig): string[] => r.pauses.map(e => e.type === 'pause' ? e.reason.kind : '?');

/** `r` holds the free cell and plays from `positionMs`. */
async function holding(r: Rig, positionMs = 60_000, ratePermille = 1_000): Promise<void> {
  const asking = r.session.requestPlayback();
  await settle();
  const take = r.cell.named('take').at(-1);
  r.cell.becomeHolder(claim(1, ME), take?.state ?? new Uint8Array(), 'take');
  await settle();
  const o = await asking;
  expect(o.kind).toBe('play');
  r.session.update({ episode: 'ep-1', show: 'show-1', positionMs, ratePermille, playing: true });
  await settle();
}
/** `r` follows OTHER, which publishes `a`; the offset to OTHER is measured as `offset`. */
async function following(r: Rig, a: NowPlayingAnchor, offset = 0): Promise<void> {
  r.cell.follow(claim(1, OTHER), a.encode());
  r.cell.emit({ event: 'message', claim: claim(1, OTHER), seq: 1, origin: OTHER, id: new Uint8Array(16), payload: a.encode() });
  r.cell.emit({ event: 'offsetChanged', peer: OTHER, offset, error: 0 });
  r.cell.emit({ event: 'presenceChanged', member: OTHER, payload: new TextEncoder().encode('{"label":"Car","playing":true}') });
  await settle();
}

describe('the now-playing kit (scripted core)', () => {
  test('opening joins, sends its presence and reports availability; the published bytes are the vector encodings', async () => {
    const r = await rig();
    expect(r.session.state.availability).toEqual({ kind: 'available' });
    expect(r.events[0]).toEqual({ type: 'availabilityChanged', availability: { kind: 'available' } });
    expect(text(r.cell.named('presence')[0]?.payload)).toBe('{"label":"Kitchen iPad","playing":false}');
    // The §S12 example, published by this kit: the same bytes as the vector file's encoding.
    const vectors = JSON.parse(readFileSync(new URL('../../conformance/0.6-sessions/now-playing-anchor.json', import.meta.url).pathname, 'utf8')) as { encode: { anchor: { at: number; positionMs: number; ratePermille: number }; text: string }[] };
    const example = vectors.encode[0]!;
    await holding(r);
    r.clock.mono = example.anchor.at;
    r.session.update({ episode: 'ep-1', show: 'show-1', positionMs: example.anchor.positionMs, ratePermille: example.anchor.ratePermille, playing: true });
    expect(r.cell.published.at(-1)).toBe(example.text);
    r.session.close();
  });

  test('an ask is passed at once: pause first, then the player is read, then the stopped anchor is published and passed', async () => {
    const r = await rig();
    await holding(r, 60_000, 1_250);
    await r.clock.advance(4_000);
    const order: string[] = [];
    r.session.on(e => { if (e.type === 'pause') order.push(`pause:${r.cell.commands.length}`); });
    r.session.positionProvider = () => { order.push(`read:${r.cell.commands.length}`); return { episode: 'ep-1', show: 'show-1', positionMs: 65_001, ratePermille: 1_250, playing: false }; };
    const before = r.cell.commands.length;
    r.cell.emit({ event: 'askReceived', from: OTHER });
    await settle();
    // Nothing was sent between the pause and the reading; then exactly: the final publish, the pass, the presence.
    expect(order).toEqual([`pause:${before}`, `read:${before}`]);
    expect(r.cell.commands.slice(before).map(c => c.name)).toEqual(['publish', 'pass', 'presence']);
    const pass = r.cell.named('pass')[0]!;
    const passed = NowPlayingAnchor.decode(pass.payload!);
    expect(pass.to).toBe(OTHER);
    expect([passed.positionMs, passed.playing, passed.ratePermille]).toEqual([65_001, false, 1_250]);
    expect(r.cell.published.at(-1)).toBe(passed.text);
    expect(r.session.state.lastStop).toEqual({ kind: 'player' });
    expect(r.session.state.isHolder).toBe(false);
    expect(pauseKinds(r)).toEqual(['passed']);
    // The core then reports the yield to the pass this device sent: no second pause.
    r.cell.set({ isHolder: false, holder: OTHER, claim: claim(2, OTHER, ME) });
    r.cell.emit({ event: 'yielded', to: claim(2, OTHER, ME) });
    await settle();
    expect(pauseKinds(r)).toEqual(['passed']);
    r.session.close();
    expect(pauseKinds(r)).toEqual(['passed']);
  });

  test('without a provider the last update is projected to the moment of the pause', async () => {
    const r = await rig();
    await holding(r, 60_000, 1_250);
    await r.clock.advance(4_000);
    r.cell.emit({ event: 'askReceived', from: OTHER });
    await settle();
    const passed = NowPlayingAnchor.decode(r.cell.named('pass')[0]!.payload!);
    expect(passed.positionMs).toBe(60_000 + 5_000);
    expect(r.session.state.lastStop).toEqual({ kind: 'lastUpdate', fallback: 'noProvider' });
    r.session.close();
  });

  test('a provider slower than its timeout, one with nothing loaded, and one with a bad reading fall back and say so', async () => {
    for (const [provider, fallback] of [
      [() => new Promise<never>(() => {}), 'timedOut'],
      [() => undefined, 'nothingLoaded'],
      [() => ({ episode: '', show: 'show-1', positionMs: 1, playing: false }), 'invalidReading'],
      [() => { throw new Error('the player is gone'); }, 'invalidReading'],
    ] as const) {
      const r = await rig({ positionProvider: provider });
      await holding(r, 5_000);
      await r.clock.advance(1_000);
      r.cell.emit({ event: 'askReceived', from: OTHER });
      await settle();
      // The fast policy's askTimeoutMs is 300: the provider gets 75 ms.
      if (fallback === 'timedOut') { expect(r.cell.named('pass').length).toBe(0); await r.clock.advance(75); }
      const passed = NowPlayingAnchor.decode(r.cell.named('pass')[0]!.payload!);
      expect({ fallback, position: passed.positionMs, stop: r.session.state.lastStop }).toEqual({ fallback, position: 6_000, stop: { kind: 'lastUpdate', fallback } });
      r.session.close();
    }
  });

  test('a seek during the pass is not published: the stopped anchor is the one read after the pause', async () => {
    const r = await rig();
    await holding(r, 1_000);
    let release: () => void = () => {};
    r.session.positionProvider = () => new Promise(resolve => { release = () => resolve({ episode: 'ep-1', show: 'show-1', positionMs: 1_500, playing: false }); });
    const published = r.cell.named('publish').length;
    r.cell.emit({ event: 'askReceived', from: OTHER });
    await settle();
    r.session.update({ episode: 'ep-1', show: 'show-1', positionMs: 300_000, ratePermille: 1_500, playing: true });
    expect(r.cell.named('publish').length).toBe(published);
    release();
    await settle();
    expect(r.cell.named('publish').length).toBe(published + 1);
    expect(NowPlayingAnchor.decode(r.cell.named('pass')[0]!.payload!).positionMs).toBe(1_500);
    expect(pauseKinds(r)).toEqual(['passed']);
    r.session.close();
  });

  test('a request made while a pass is in flight never asks this device itself: it waits, then is an ordinary request', async () => {
    const r = await rig();
    await holding(r, 10_000);
    let release: () => void = () => {};
    r.session.positionProvider = () => new Promise(resolve => { release = () => resolve({ episode: 'ep-1', show: 'show-1', positionMs: 10_500, playing: false }); });
    r.cell.emit({ event: 'askReceived', from: OTHER });
    await settle();
    const outcomes: NowPlayingRequestOutcome[] = [];
    void r.session.requestPlayback().then(o => outcomes.push(o));
    await settle();
    expect(r.session.state.requesting).toBe(true);
    expect(r.cell.named('ask').length + r.cell.named('take').length).toBe(1); // only the take of holding()
    release();
    await settle();
    expect(r.cell.named('pass').length).toBe(1);
    // The core reports the yield to this device's own pass: the pass has settled, and OTHER holds.
    r.cell.follow(claim(2, OTHER, ME));
    r.cell.emit({ event: 'yielded', to: claim(2, OTHER, ME) });
    await settle();
    // Now an ordinary request from a non-holder: it asks OTHER.
    expect(r.cell.named('ask').length).toBe(1);
    expect(outcomes).toEqual([]);
    r.cell.emit({ event: 'declined', from: OTHER });
    await settle();
    expect(outcomes.map(o => o.kind)).toEqual(['declined']);
    expect(pauseKinds(r)).toEqual(['passed']);
    r.session.close();
  });

  test('a request made while a pass is in flight that the core refuses plays here as holder; one aborted meanwhile is cancelled', async () => {
    const r = await rig();
    await holding(r, 10_000);
    let release: () => void = () => {};
    r.session.positionProvider = () => new Promise(resolve => { release = () => resolve(undefined); });
    r.cell.refuse.set('pass', Object.assign(new Error('refused'), { code: 'session:notAsked' }));
    r.cell.emit({ event: 'askReceived', from: OTHER });
    await settle();
    const controller = new AbortController();
    const aborted = r.session.requestPlayback({ signal: controller.signal });
    const waiting = r.session.requestPlayback();
    controller.abort();
    expect(await aborted).toEqual({ kind: 'cancelled' });
    release();
    await settle();
    const o = await waiting;
    expect(o.kind === 'play' && o.start?.source).toEqual({ kind: 'held' });
    expect([r.session.state.isHolder, r.cell.named('ask').length]).toEqual([true, 0]);
    r.session.close();
  });

  test('closing while a request waits for a pass answers it playLocally (closed)', async () => {
    const r = await rig();
    await holding(r, 10_000);
    r.session.positionProvider = () => new Promise(() => {});
    r.cell.emit({ event: 'askReceived', from: OTHER });
    await settle();
    const waiting = r.session.requestPlayback();
    await settle();
    r.session.close();
    const o = await waiting;
    expect(o.kind === 'playLocally' && o.reason.kind).toBe('closed');
  });

  test('with never every ask is declined, and nobody pauses', async () => {
    const r = await rig({ handoffPolicy: 'never' });
    await holding(r);
    r.cell.emit({ event: 'askReceived', from: OTHER });
    await settle();
    expect(r.cell.named('decline').map(c => c.to)).toEqual([OTHER]);
    expect(r.pauses).toEqual([]);
    expect(r.session.state.isHolder).toBe(true);
    r.session.close();
  });

  test('a request asks the holder, then gives the want its state; the pass answers play from the exact passed position', async () => {
    const r = await rig();
    await following(r, anchor(60_000, 9_000, { ratePermille: 1_250 }));
    expect(r.session.state.holder).toEqual({ id: OTHER, label: 'Car', isThisDevice: false });
    const asking = r.session.requestPlayback();
    await settle();
    expect(r.cell.commands.filter(c => c.name === 'ask' || c.name === 'take').map(c => c.name)).toEqual(['ask', 'take']);
    // The take's state is the holder's anchor re-stamped on this clock: projected by 1,000 ms at 1.25x.
    const restamped = NowPlayingAnchor.decode(r.cell.named('take')[0]!.state!);
    expect([restamped.positionMs, restamped.at, restamped.playing]).toEqual([61_250, 10_000, true]);
    expect(r.session.state.requesting).toBe(true);
    const stopped = anchor(65_000, 9_500, { playing: false, ratePermille: 1_250 });
    r.cell.becomeHolder(claim(2, ME, OTHER), stopped.encode(), 'pass');
    const o = await asking;
    if (o.kind !== 'play' || !o.start) throw new Error(JSON.stringify(o));
    expect(o.start.source).toEqual({ kind: 'passed', from: OTHER });
    expect([o.start.positionMs, o.start.anchor.playing, o.start.projection?.errorBoundMs]).toEqual([65_000, false, 0]);
    await settle();
    // It publishes playing from there before it answers, and holds the role.
    const now = NowPlayingAnchor.decode(r.cell.named('publish').at(-1)!.payload!);
    expect([now.positionMs, now.playing, now.ratePermille]).toEqual([65_000, true, 1_250]);
    expect([r.session.state.isHolder, r.session.state.requesting, r.session.state.writesPassiveProgress]).toEqual([true, false, true]);
    r.session.close();
  });

  test('with nobody holding a request takes at once', async () => {
    const r = await rig();
    const asking = r.session.requestPlayback();
    await settle();
    expect(r.cell.commands.filter(c => c.name === 'ask' || c.name === 'take').map(c => c.name)).toEqual(['take']);
    r.cell.becomeHolder(claim(1, ME), new Uint8Array(), 'take');
    expect(await asking).toEqual({ kind: 'play' });
    r.session.close();
  });

  test('a lapsed holder is taken over from its last anchor, projected, and the projection is capped at the limit', async () => {
    for (const [wait, capped] of [[2_000, false], [120_000, true]] as const) {
      const r = await rig();
      const published = anchor(0, 10_000);
      await following(r, published);
      await r.clock.advance(wait);
      r.cell.emit({ event: 'holderLapsed', holder: OTHER });
      await settle();
      expect(r.session.state.holderLapsed).toBe(true);
      const asking = r.session.requestPlayback();
      await settle();
      const take = r.cell.named('take').at(-1)!;
      r.cell.becomeHolder(claim(2, ME), take.state!, 'take');
      const o = await asking;
      if (o.kind !== 'play' || !o.start) throw new Error(JSON.stringify(o));
      expect(o.start.source).toEqual({ kind: 'taken', from: OTHER });
      // The take's own state is on this device's clock: not projected again. The fast policy's limit is 61,500 ms.
      expect(o.start.publisher).toBe(ME);
      expect(o.start.positionMs).toBe(capped ? 61_500 : wait);
      r.session.close();
    }
  });

  test('two requests share one wait; aborting one answers cancelled for that caller alone; an aborted signal never asks', async () => {
    const r = await rig();
    await following(r, anchor(20_000, 10_000));
    const controller = new AbortController();
    const first = r.session.requestPlayback({ signal: controller.signal });
    const second = r.session.requestPlayback();
    await settle();
    expect(r.cell.named('ask').length).toBe(1);
    controller.abort();
    expect(await first).toEqual({ kind: 'cancelled' });
    expect(r.session.state.requesting).toBe(true);
    const early = new AbortController(); early.abort();
    const asks = r.cell.commands.length;
    expect(await r.session.requestPlayback({ signal: early.signal })).toEqual({ kind: 'cancelled' });
    expect(r.cell.commands.length).toBe(asks);
    r.cell.becomeHolder(claim(2, ME, OTHER), anchor(20_100, 10_100, { playing: false }).encode(), 'pass');
    expect((await second).kind).toBe('play');
    r.session.close();
  });

  test('the request deadline answers playLocally (noAnswer) at the default and at a configured time; nobody is displaced', async () => {
    for (const [requestTimeoutMs, due] of [[undefined, 2_100], [500, 500]] as const) {
      const r = await rig(requestTimeoutMs === undefined ? {} : { requestTimeoutMs });
      await following(r, anchor(0, 10_000));
      const outcomes: NowPlayingRequestOutcome[] = [];
      void r.session.requestPlayback().then(o => outcomes.push(o));
      await r.clock.advance(due - 1);
      expect(outcomes).toEqual([]);
      await r.clock.advance(1);
      expect(outcomes.map(o => o.kind === 'playLocally' ? o.reason.kind : o.kind)).toEqual(['noAnswer']);
      expect(outcomes[0]?.kind === 'playLocally' && outcomes[0].start?.anchor.episode).toBe('ep-1');
      expect([r.session.state.isHolder, r.session.state.requesting]).toEqual([false, false]);
      r.session.close();
    }
  });

  test('a pass after a cancelled request leaves this device paused at the passed position, whatever it played meanwhile', async () => {
    const r = await rig();
    await following(r, anchor(20_000, 10_000));
    const asking = r.session.requestPlayback();
    await settle();
    r.session.cancelRequest();
    expect(await asking).toEqual({ kind: 'cancelled' });
    r.session.update({ episode: 'ep-9', show: 'show-1', positionMs: 5, playing: true });
    await r.clock.advance(100);
    r.cell.becomeHolder(claim(2, ME, OTHER), anchor(20_100, 10_100, { playing: false }).encode(), 'pass');
    await settle();
    const mine = r.session.state.localAnchor!;
    expect([mine.episode, mine.positionMs, mine.playing]).toEqual(['ep-1', 20_100, false]);
    expect(r.cell.published.at(-1)).toBe(mine.text);
    expect([r.session.state.isHolder, r.pauses.length]).toEqual([true, 0]);
    r.session.close();
  });

  test('an asker told to play locally that later holds publishes its own playback', async () => {
    const r = await rig();
    await following(r, anchor(20_000, 10_000));
    const asking = r.session.requestPlayback();
    await r.clock.advance(2_200);
    expect((await asking).kind).toBe('playLocally');
    r.session.update({ episode: 'ep-9', show: 'show-1', positionMs: 5, playing: true });
    await r.clock.advance(100);
    r.cell.becomeHolder(claim(2, ME, OTHER), anchor(20_100, 10_100, { playing: false }).encode(), 'pass');
    await settle();
    const last = NowPlayingAnchor.decode(r.cell.named('publish').at(-1)!.payload!);
    expect([last.episode, last.playing, last.positionMs]).toEqual(['ep-9', true, 105]);
    r.session.close();
  });

  test('a displacement pauses once; a later one while not holding does not; the state of another device is reported', async () => {
    const r = await rig();
    await holding(r);
    r.cell.set({ isHolder: false, holder: OTHER, claim: claim(2, OTHER) });
    r.cell.emit({ event: 'yielded', to: claim(2, OTHER) });
    r.cell.emit({ event: 'yielded', to: claim(3, OTHER) });
    await settle();
    expect(r.pauses).toEqual([{ type: 'pause', reason: { kind: 'displaced', by: { id: OTHER, isThisDevice: false } } }]);
    expect(r.session.state.localAnchor?.playing).toBe(false);
    r.cell.emit({ event: 'latePass', from: OTHER, claim: claim(4, ME, OTHER), snapshot: anchor(7, 1).encode() });
    await settle();
    const other = r.events.find(e => e.type === 'otherState');
    expect(other?.type === 'otherState' && other.anchor?.positionMs).toBe(7);
    r.session.close();
    expect(r.pauses.length).toBe(1);
  });

  test('a pass the core refuses leaves this device holding, paused, and says so', async () => {
    const r = await rig();
    await holding(r, 10_000);
    r.cell.refuse.set('pass', Object.assign(new Error('refused'), { code: 'session:notAsked' }));
    r.cell.emit({ event: 'askReceived', from: OTHER });
    await settle();
    expect(r.events.filter(e => e.type === 'passFailed')).toEqual([{ type: 'passFailed', to: { id: OTHER, isThisDevice: false }, reason: 'session:notAsked' }]);
    expect([r.session.state.isHolder, r.session.state.localAnchor?.playing, r.pauses.length]).toEqual([true, false, 1]);
    r.session.close();
  });

  test('closing while holding pauses once and answers every waiting caller; closing clears every timer', async () => {
    const r = await rig();
    await holding(r);
    expect(r.clock.pending).toBeGreaterThan(0);
    r.session.close();
    r.session.close();
    expect(pauseKinds(r)).toEqual(['ended']);
    expect([r.session.state.isHolder, r.session.state.availability]).toEqual([false, { kind: 'unavailable', reason: { kind: 'closed' } }]);
    expect(r.clock.pending).toBe(0);
    const s = await rig();
    await following(s, anchor(0, 10_000));
    const waiting = [s.session.requestPlayback(), s.session.requestPlayback()];
    await settle();
    s.session.close();
    for (const o of await Promise.all(waiting)) expect(o.kind === 'playLocally' && o.reason.kind).toBe('closed');
    expect(s.clock.pending).toBe(0);
  });

  test('leaving while holding pauses once, reads the player, publishes the stopped position, then leaves', async () => {
    const r = await rig();
    await holding(r, 5_000);
    r.session.positionProvider = () => ({ episode: 'ep-1', show: 'show-1', positionMs: 7_777, playing: false });
    const mark = r.cell.commands.length;
    await r.session.leave();
    expect(pauseKinds(r)).toEqual(['ended']);
    expect(r.cell.commands.slice(mark).map(c => c.name)).toEqual(['presence', 'publish', 'leave']);
    expect(NowPlayingAnchor.decode(r.cell.named('publish').at(-1)!.payload!).positionMs).toBe(7_777);
    expect(r.session.state.lastStop).toEqual({ kind: 'player' });
    expect(r.cell.left).toBe(true);
  });

  test('the holder republishes while playing within republishMs, re-stamped; presence goes every third of its timeout', async () => {
    const r = await rig({ republishMs: 10_000 });
    await holding(r, 1_000);
    const published = r.cell.named('publish').length;
    await r.clock.advance(10_000);
    const again = r.cell.named('publish').slice(published).map(c => NowPlayingAnchor.decode(c.payload!));
    expect(again.length).toBe(1);
    expect([again[0]!.positionMs, again[0]!.at, again[0]!.playing]).toEqual([11_000, r.clock.mono, true]);
    // presenceTimeoutMs 1,500: every 1,000 ms at least (the floor).
    const presences = r.cell.named('presence').map(c => c.at);
    const gaps = presences.slice(1).map((t, i) => t - (presences[i] as number));
    expect(Math.max(...gaps)).toBeLessThanOrEqual(1_000);
    // A paused holder does not republish.
    r.session.update({ episode: 'ep-1', show: 'show-1', positionMs: 11_000, playing: false });
    const paused = r.cell.named('publish').length;
    await r.clock.advance(30_000);
    expect(r.cell.named('publish').length).toBe(paused);
    // republishMs is kept within 59 s whatever is asked.
    const s = await rig({ republishMs: 600_000 });
    await holding(s, 0);
    const n = s.cell.named('publish').length;
    await s.clock.advance(59_000);
    expect(s.cell.named('publish').length).toBe(n + 1);
    r.session.close(); s.session.close();
  });

  test('a follower measures its offset when a holder appears and every pingMs', async () => {
    const r = await rig({ pingMs: 5_000 });
    r.cell.follow(claim(1, OTHER));
    await settle();
    expect(r.cell.named('ping').map(c => c.to)).toEqual([OTHER]);
    await r.clock.advance(5_000);
    expect(r.cell.named('ping').length).toBe(2);
    r.session.close();
  });

  test('timers held back by a hidden tab: the next frame the host sends or receives runs the overdue republish', async () => {
    const r = await rig({ republishMs: 10_000 });
    await holding(r, 0);
    const n = r.cell.named('publish').length;
    r.clock.throttled = true;
    await r.clock.advance(40_000);
    expect(r.cell.named('publish').length).toBe(n);
    r.cell.hostEvent({ type: 'session' });
    await settle();
    const late = NowPlayingAnchor.decode(r.cell.named('publish').at(-1)!.payload!);
    expect(r.cell.named('publish').length).toBe(n + 1);
    expect([late.positionMs, late.at]).toEqual([40_000, r.clock.mono]);
    // checkNow does the same when the page becomes visible.
    await r.clock.advance(20_000);
    r.session.checkNow();
    await settle();
    expect(r.cell.named('publish').length).toBe(n + 2);
    r.session.close();
  });

  test('after a freeze the offsets are measured again before a start is projected', async () => {
    const r = await rig();
    await following(r, anchor(0, 10_000), 0);
    r.session.resumed();
    await settle();
    expect(r.session.offsetForTests(OTHER)).toBeUndefined();
    expect(r.cell.named('ping').length).toBeGreaterThanOrEqual(2);
    const o = await r.session.requestPlayback({ signal: AbortSignal.abort() });
    expect(o.kind).toBe('cancelled');
    r.session.streamChanged(false);
    await settle();
    const local = await r.session.requestPlayback();
    if (local.kind !== 'playLocally') throw new Error(local.kind);
    expect([local.reason.kind, local.start?.projection, local.start?.positionMs]).toEqual(['streamDown', undefined, 0]);
    r.session.close();
  });

  test('the stream going down answers waiting requests and every new one at once; nobody is told to pause', async () => {
    const r = await rig();
    await holding(r);
    r.session.streamChanged(false);
    await settle();
    expect(r.session.state.availability).toEqual({ kind: 'unavailable', reason: { kind: 'streamDown' } });
    expect(r.events.some(e => e.type === 'availabilityChanged' && e.availability.kind === 'unavailable')).toBe(true);
    expect(r.session.state.writesPassiveProgress).toBe(true);
    r.session.update({ episode: 'ep-2', show: 'show-1', positionMs: 9_000, playing: true });
    expect([r.session.state.isHolder, r.pauses.length]).toEqual([true, 0]);
    const s = await rig();
    await following(s, anchor(0, 10_000));
    const waiting = s.session.requestPlayback();
    await settle();
    s.session.streamChanged(false);
    const o = await waiting;
    expect(o.kind === 'playLocally' && o.reason.kind).toBe('streamDown');
    r.session.close(); s.session.close();
  });

  test('a failed cell pauses the holder once and answers playLocally; a superseded one says superseded', async () => {
    for (const reason of ['store', 'superseded']) {
      const r = await rig();
      await holding(r);
      r.cell.hostEvent({ type: 'failed', reason });
      await settle();
      expect(r.pauses).toEqual([{ type: 'pause', reason: reason === 'superseded' ? { kind: 'superseded' } : { kind: 'failed', reason } }]);
      expect(r.session.state.availability).toEqual({ kind: 'unavailable', reason: { kind: 'cellFailed', reason } });
      const o = await r.session.requestPlayback();
      expect(o.kind === 'playLocally' && o.reason).toEqual({ kind: 'cellFailed', reason });
      expect(r.clock.pending).toBe(0);
      r.session.close();
      expect(r.pauses.length).toBe(1);
    }
  });

  test('a restarted holder holds from the start; told it was taken over, it pauses once (kept until a listener is added)', async () => {
    const stored = { claim: JSON.stringify({ claim: { term: 3, rank: 0, holder: ME }, released: false }), fence: { generation: 1, seq: 2 } };
    const r = await rig({ restoredAnchor: anchor(5_000, 9_000, { playing: false }) }, { stored, listen: false });
    expect(r.session.state.isHolder).toBe(false);
    const kept: NowPlayingEvent[] = [];
    r.session.on(e => kept.push(e));
    expect(kept.map(e => e.type)).toEqual(['pause', 'availabilityChanged']);
    expect(kept[0]).toEqual({ type: 'pause', reason: { kind: 'displaced' } });
    r.session.close();
    expect(kept.filter(e => e.type === 'pause').length).toBe(1);
    // A released stored claim is not held.
    const released = { claim: JSON.stringify({ claim: { term: 3, rank: 0, holder: ME }, released: true }), fence: { generation: 1, seq: 2 } };
    const s = await rig({}, { stored: released });
    expect(s.pauses).toEqual([]);
    s.session.close();
  });

  test('a restarted holder retaking with its kept anchor publishes it re-stamped, without being asked', async () => {
    const kept = anchor(5_000, 9_000);
    const stored = { claim: JSON.stringify({ claim: { term: 3, rank: 0, holder: ME } }), fence: { generation: 1, seq: 2 } };
    const r = await rig({ restoredAnchor: kept }, { stored, cellState: { isHolder: true, gated: true, holder: ME, claim: claim(3, ME) } });
    expect([r.session.state.isHolder, r.session.state.gated]).toEqual([true, true]);
    await r.clock.advance(400);
    r.cell.set({ gated: false, claim: claim(4, ME) });
    r.cell.emit({ event: 'becameHolder', claim: claim(4, ME), snapshot: kept.encode(), via: 'take' });
    await settle();
    const p = NowPlayingAnchor.decode(r.cell.named('publish').at(-1)!.payload!);
    expect([p.positionMs, p.at, p.playing]).toEqual([5_000 + (r.clock.mono - 9_000), r.clock.mono, true]);
    expect(r.pauses).toEqual([]);
    r.session.close();
  });

  test('not entitled, read-only, or a cell that cannot be joined: playLocally at once from what this device knows', async () => {
    const denied = await rig({}, { joinError: Object.assign(new Error('denied'), { code: 'denied:notGranted' }) });
    expect(denied.session.state.availability).toEqual({ kind: 'unavailable', reason: { kind: 'notEntitled' } });
    const broken = await rig({}, { joinError: new Error('no store') });
    expect(broken.session.state.availability.kind === 'unavailable' && broken.session.state.availability.reason.kind).toBe('couldNotJoin');
    broken.session.update({ episode: 'ep-1', show: 'show-1', positionMs: 5, playing: true });
    const o = await broken.session.requestPlayback();
    if (o.kind !== 'playLocally') throw new Error(o.kind);
    expect([o.reason.kind, o.start?.source, o.start?.positionMs]).toEqual(['couldNotJoin', { kind: 'local' }, 5]);
    const reader = await rig();
    reader.cell.set({ canWrite: false });
    await settle();
    expect(reader.session.state.availability).toEqual({ kind: 'unavailable', reason: { kind: 'readOnly' } });
    expect((await reader.session.requestPlayback()).kind).toBe('playLocally');
    for (const r of [denied, broken, reader]) r.session.close();
  });

  test('the page life cycle hooks reconnect, run housekeeping, re-measure after a freeze, and close on unload', async () => {
    const r = await rig();
    const target = (): EventTarget & { visibilityState?: string } => new EventTarget();
    const win = target(); const doc = target();
    let retries = 0;
    const detach = attachNowPlayingLifecycle(r.session, { retryNow: () => { retries++; } }, { window: win, document: doc });
    doc.visibilityState = 'hidden'; doc.dispatchEvent(new Event('visibilitychange'));
    expect(retries).toBe(0);
    doc.visibilityState = 'visible'; doc.dispatchEvent(new Event('visibilitychange'));
    win.dispatchEvent(new Event('online'));
    doc.dispatchEvent(new Event('resume'));
    expect(retries).toBe(3);
    const persisted = Object.assign(new Event('pagehide'), { persisted: true });
    win.dispatchEvent(persisted);
    expect(r.session.state.availability.kind).toBe('available');
    win.dispatchEvent(Object.assign(new Event('pagehide'), { persisted: false }));
    expect(r.session.state.availability).toEqual({ kind: 'unavailable', reason: { kind: 'closed' } });
    detach();
    doc.dispatchEvent(new Event('visibilitychange'));
    expect(retries).toBe(3);
  });
});

void FAST; void ManualClock;
