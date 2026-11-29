// The `now-playing` cell end to end through the listening kit's public API: two members of one account, each with its
// own HomeStreamHost over a real WebSocket to a real home (relay/server.js on Bun with the Rust home module), its own
// claim store, and the system clock. A plays at 1.25x; B's user presses Play: B asks, A pauses and passes, B starts
// from A's exact stopped position, and A follows B. The JavaScript counterpart of the Swift kit's end-to-end test.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { accountOf, MemoryClaimStore, SessionCellHost, type CellHostEvent, type HomeStreamHost } from '../src/hosts/index.js';
import { init } from '../src/session/index.js';
import { decodeNowPlayingAnchor, NowPlayingSession, nowPlayingProjection, sameAnchor, type NowPlayingPauseReason } from '../src/listening/index.js';
import type { Member } from './world.ts';
import { BunRelayHost } from '../test05/relay-bun.ts';
import { world } from './world.ts';

const host = new BunRelayHost();
/** The public `open` path, with the cell host's reports also kept in `log` (to read the offsets and bytes the core saw). */
async function open(m: Member, label: string, log: CellHostEvent[]): Promise<NowPlayingSession> {
  const account = accountOf(m.device.session); const stream: HomeStreamHost = m.stream;
  return NowPlayingSession.openWith({
    member: account.member, options: { label }, stream,
    make: () => ({ account, carrier: stream, namespace: NowPlayingSession.namespace, cell: NowPlayingSession.cellName, store: new MemoryClaimStore() }),
    openHost: (o, listener) => SessionCellHost.open(o, e => { log.push(e); listener(e); }),
  });
}
const offsetIn = (log: CellHostEvent[], peer: string): { offset: number; error: number } | undefined => {
  for (let i = log.length - 1; i >= 0; i--) {
    const e = log[i]!;
    if (e.type === 'session' && e.event.event === 'offsetChanged' && e.event.peer === peer) return { offset: e.event.offset as number, error: e.event.error as number };
  }
  return undefined;
};
beforeAll(async () => { BunRelayHost.module(); await init(); });
afterAll(async () => { await host.stopAll(); });

test('now-playing: B requests playback while A plays, starts from A\'s exact stopped position, and A pauses once', async () => {
  const w = await world(host);
  const { a, b } = w;
  const sessions: NowPlayingSession[] = [];
  try {
    a.startStream(); b.startStream();
    await a.when('A\'s stream is live', () => a.stream.live);
    await b.when('B\'s stream is live', () => b.stream.live);
    const logA: CellHostEvent[] = []; const logB: CellHostEvent[] = [];
    const npA = await open(a, 'Kitchen iPad', logA);
    const npB = await open(b, 'Car', logB);
    sessions.push(npA, npB);
    // What reached B's core as A's state: ordered messages' payloads and snapshots, as the frames carried them.
    const received = (): string[] => logB.flatMap(e => e.type !== 'session' ? [] : e.event.event === 'message' ? [atob(e.event.payload as string)]
      : e.event.event === 'snapshot' ? [atob(e.event.snapshot as string)] : []);
    await a.when('A\'s cell is available', () => npA.state.availability.kind === 'available');
    await b.when('B\'s cell is available', () => npB.state.availability.kind === 'available');

    // A's player stops where it is when A is told to pause; the provider reads it.
    let stoppedAt: number | undefined; let read: number | undefined;
    const pauses: { at: number; reason: NowPlayingPauseReason }[] = [];
    npA.on(event => { if (event.type === 'pause') { stoppedAt = Math.floor(performance.now()); pauses.push({ at: performance.now(), reason: event.reason }); } });

    // A plays: nobody holds the cell, so A takes it; then its audio starts at 1,234,567 ms, 1.25x.
    expect((await npA.requestPlayback()).kind).toBe('play');
    npA.update({ episode: 'ep-1', show: 'show-1', positionMs: 1_234_567, ratePermille: 1_250, playing: true });
    const playingBytes = npA.keptAnchor()!;
    const playing = decodeNowPlayingAnchor(playingBytes);
    const project = (at: number, clock = { offsetMs: 0, errorMs: 0, sampleAgeMs: 0 }) => nowPlayingProjection(playingBytes, at, clock, 75_000);
    npA.positionProvider = () => {
      const position = project(stoppedAt ?? Math.floor(performance.now())).positionMs;
      read = position;
      return { episode: 'ep-1', show: 'show-1', positionMs: position, ratePermille: 1_250, playing: false };
    };
    await b.when('B follows A\'s anchor and has measured its offset to A',
      () => npB.state.holder?.id === a.id && sameAnchor(playing, npB.state.lastAnchor) && offsetIn(logB, a.id) !== undefined);
    await b.when('B knows A\'s label', () => npB.state.holder?.label === 'Kitchen iPad');
    // The bytes B received are A's anchor in its canonical encoding (the vector file's rules), byte for byte.
    const text = new TextDecoder().decode(playingBytes);
    await b.when('B received A\'s anchor', () => received().includes(text));
    await new Promise(resolve => setTimeout(resolve, 700));

    // While following: B's projection of A's position against A's own, at one instant. Both run in this process on one
    // monotonic clock, so the true offset is 0 and the difference is the translation's whole error.
    const { offset, error } = offsetIn(logB, a.id)!;
    const now = Math.floor(performance.now());
    const onB = project(now, { offsetMs: offset, errorMs: error, sampleAgeMs: 0 });
    const onA = project(now);
    const followError = Math.abs(onB.positionMs - onA.positionMs);
    expect(followError).toBeLessThanOrEqual(onB.errorBoundMs);

    // B's user presses Play.
    const pressed = performance.now();
    const outcome = await npB.requestPlayback();
    const started = performance.now(); const startedMono = Math.floor(performance.now());
    if (outcome.kind !== 'play' || !outcome.start) throw new Error(`B: ${JSON.stringify(outcome)}`);
    const start = outcome.start;
    await a.when('A is told to pause', () => pauses.length > 0);
    const stopped = npA.state.localAnchor!;
    expect([stopped.positionMs, npA.state.lastStop]).toEqual([read, { kind: 'player' }]);
    expect(pauses[0]?.reason).toEqual({ kind: 'passed', to: { id: b.id, label: 'Car', isThisDevice: false } });
    expect(start.source).toEqual({ kind: 'passed', from: a.id });
    // §S12: the new holder starts from the passed position exactly.
    const positionError = start.positionMs - stopped.positionMs;
    expect([positionError, stopped.playing]).toEqual([0, false]);
    const behind = project(startedMono).positionMs - start.positionMs;
    console.log(`now-playing handoff (real home, WebSocket, JavaScript adapter over the core's machine): B's request -> A's pause event ${(pauses[0]!.at - pressed).toFixed(1)} ms; `
      + `-> B's start ${(started - pressed).toFixed(1)} ms; position error vs A's stopped position ${positionError} ms; B starts ${behind} ms behind A's `
      + `uninterrupted 1.25x trajectory; while following, B's projection was ${followError} ms from A's (bound ${onB.errorBoundMs} ms, offset ${offset} ms, error ${error} ms)`);
    expect([npB.state.isHolder, npA.state.isHolder]).toEqual([true, false]);
    expect(started - pressed).toBeLessThan(1_000);

    // A follows B, which plays on from that position; A is told to pause exactly once.
    await a.when('A follows B', () => npA.state.holder?.id === b.id && npA.state.lastAnchor?.playing === true);
    expect(npA.state.lastAnchor?.positionMs).toBe(stopped.positionMs);
    await new Promise(resolve => setTimeout(resolve, 1_000));
    expect(pauses.length).toBe(1);
    expect([npA.state.writesPassiveProgress, npB.state.writesPassiveProgress]).toEqual([false, true]);
  } finally {
    for (const s of sessions) s.close();
    await w.stop();
  }
}, 120_000);
