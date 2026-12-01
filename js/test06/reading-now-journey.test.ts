// The `reading-now` cell end to end through the reading kit's public API, with the `now-playing` cell open beside it
// on the same stream: two members of one account, each with one HomeStreamHost over a real WebSocket to a real home
// (relay/server.js on Bun with the Rust home module), and each cell with its own claim store. Stage 2 of the gate of
// docs/reading-now-cell.md §7:
//
// - the role passes mid-reading and back with no lost place (final message bytes = pass snapshot = the new holder's
//   starting state = the start its application is given), while the other cell is undisturbed;
// - a take after the reader's network is cut, which leaves the other cell's holder and claim store untouched;
// - `here` against `continue`;
// - a member entitled to only one of the two namespaces cannot join the other cell, and its own cell works.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { accountOf, SessionCellHost, type CellHostEvent, type HomeStreamHost } from '../src/hosts/index.js';
import { init } from '../src/session/index.js';
import { NowPlayingSession, type NowPlayingEvent } from '../src/listening/index.js';
import {
  ReadingNowSession, type ReadingNowAnchor, type ReadingNowEvent, type ReadingNowPlace, type ReadingNowRequestOutcome, type ReadingNowStart,
} from '../src/reading/index.js';
import { BunRelayHost } from '../test05/relay-bun.ts';
import { TestStore } from './fakes.ts';
import { fastPolicy, world, type Member } from './world.ts';

const host = new BunRelayHost();
const BOTH = ['listening.podcasts', 'reading.books'];

/** One member's cell through a kit: the session, what its cell host reported, what the kit told the app, and its claim store. */
interface Opened<S, E> { session: S; log: CellHostEvent[]; events: E[]; store: TestStore }

async function openReading(m: Member, label: string, policy?: string): Promise<Opened<ReadingNowSession, ReadingNowEvent>> {
  const account = accountOf(m.device.session); const stream: HomeStreamHost = m.stream;
  const log: CellHostEvent[] = []; const events: ReadingNowEvent[] = []; const store = new TestStore();
  const session = await ReadingNowSession.openWith({
    member: account.member, options: { label, ...(policy !== undefined ? { cellPolicy: policy } : {}) }, stream,
    make: () => ({ account, carrier: stream, namespace: ReadingNowSession.namespace, cell: ReadingNowSession.cellName, store }),
    openHost: (o, listener) => SessionCellHost.open(o, e => { log.push(e); listener(e); }),
  });
  // As an application does: each write asked for is made, and reported done.
  session.on(event => { events.push(event); if (event.type === 'writePosition') session.positionWritten(event.write, true); });
  return { session, log, events, store };
}
async function openListening(m: Member, label: string): Promise<Opened<NowPlayingSession, NowPlayingEvent>> {
  const account = accountOf(m.device.session); const stream: HomeStreamHost = m.stream;
  const log: CellHostEvent[] = []; const events: NowPlayingEvent[] = []; const store = new TestStore();
  const session = await NowPlayingSession.openWith({
    member: account.member, options: { label }, stream,
    make: () => ({ account, carrier: stream, namespace: NowPlayingSession.namespace, cell: NowPlayingSession.cellName, store }),
    openHost: (o, listener) => SessionCellHost.open(o, e => { log.push(e); listener(e); }),
  });
  session.on(event => events.push(event));
  return { session, log, events, store };
}

const place = (page: number, reading = true): ReadingNowPlace => ({ book: 'book-1', progress: page * 1_000, page, locator: `loc-${page}`, reading });
const anchor = (page: number, reading: boolean): ReadingNowAnchor => ({ book: 'book-1', locator: `loc-${page}`, page, progress: page * 1_000, reading });
const startOf = (o: ReadingNowRequestOutcome): ReadingNowStart => {
  if ((o.kind !== 'read' && o.kind !== 'readLocally') || !o.start) throw new Error(`no start: ${JSON.stringify(o)}`);
  return o.start;
};
const kinds = <E extends { type: string }>(events: E[], type: E['type']): E[] => events.filter(e => e.type === type);
/** The payloads (as text) of the ordered messages this member's own endpoint reported for its own publishes. */
const published = (log: CellHostEvent[], me: string): string[] =>
  log.flatMap(e => e.type === 'session' && e.event.event === 'message' && e.event.origin === me ? [atob(e.event.payload as string)] : []);
/** The states (as text) this member started with each time it became holder by a pass. */
const passedIn = (log: CellHostEvent[]): string[] =>
  log.flatMap(e => e.type === 'session' && e.event.event === 'becameHolder' && e.event.via === 'pass' ? [atob(e.event.snapshot as string)] : []);
const canonical = (a: ReadingNowAnchor): string => JSON.stringify({ book: a.book, locator: a.locator, page: a.page, progress: a.progress, reading: a.reading });
/** What a claim store holds and how often it was written. */
const stored = (s: TestStore): [string | undefined, number] => [s.value, s.writes.length];

beforeAll(async () => { BunRelayHost.module(); await init(); });
afterAll(async () => { await host.stopAll(); });

test('two cells on one stream: reading passes mid-reading and back with no lost place; a take leaves now-playing untouched', async () => {
  const w = await world(host, { namespaces: BOTH });
  const { a, b } = w;
  const closing: { close(): void }[] = [];
  try {
    a.startStream(); b.startStream();
    await a.when('A\'s stream is live', () => a.stream.live);
    await b.when('B\'s stream is live', () => b.stream.live);
    // Both cells on each member's one stream. The reading cell uses the fast policy (its timings are the policy's to
    // choose) so that the take below does not wait 15 s; now-playing keeps the default.
    const npA = await openListening(a, 'Phone'); const npB = await openListening(b, 'Tablet');
    const rnA = await openReading(a, 'Phone', fastPolicy()); const rnB = await openReading(b, 'Tablet', fastPolicy());
    closing.push(npA.session, npB.session, rnA.session, rnB.session);
    for (const [m, s] of [[a, npA.session], [b, npB.session], [a, rnA.session], [b, rnB.session]] as const) {
      await m.when('a cell is available', () => s.state.availability.kind === 'available');
    }

    // A plays a podcast: it holds now-playing, and B follows it.
    expect((await npA.session.requestPlayback()).kind).toBe('play');
    npA.session.update({ episode: 'ep-1', show: 'show-1', positionMs: 60_000, ratePermille: 1_000, playing: true });
    await b.when('B follows A in now-playing', () => npB.session.state.holder?.id === a.id && npB.session.state.lastAnchor?.positionMs === 60_000);

    // A reads: nobody holds reading-now, so A takes it. Five page turns; B mirrors the last one.
    expect(await rnA.session.requestReading()).toEqual({ kind: 'read' });
    for (let page = 1; page <= 5; page++) rnA.session.update(place(page));
    await b.when('B mirrors page 5', () => rnB.session.state.holder?.id === a.id && rnB.session.state.lastAnchor?.page === 5);
    expect(rnB.session.state.lastAnchor).toEqual(anchor(5, true));
    expect([rnA.session.state.writesPassivePosition, rnB.session.state.writesPassivePosition]).toEqual([true, false]);
    // Page turns are not written: the cell carries them.
    expect(kinds(rnA.events, 'writePosition')).toEqual([]);

    // The person opens the book on B (a request is `continue` unless it says otherwise).
    const first = startOf(await rnB.session.requestReading());
    expect(first).toEqual({ source: { kind: 'passed', from: a.id }, anchor: anchor(5, false), publisher: a.id, lastKnown: false });
    await a.when('A stepped back', () => kinds(rnA.events, 'stepBack').length > 0);
    // No lost place: A's final ordered message, the state B started with and B's start are the same bytes.
    const stopped = canonical(anchor(5, false));
    expect(published(rnA.log, a.id).at(-1)).toBe(stopped);
    expect(passedIn(rnB.log)).toEqual([stopped]);
    expect(canonical(first.anchor)).toBe(stopped);
    // A stepped back once and was asked to write that place once, with the fields of its `position` operation.
    expect(kinds(rnA.events, 'stepBack')).toEqual([{ type: 'stepBack', reason: { kind: 'passed', to: { id: b.id, label: 'Tablet', isThisDevice: false } } }]);
    expect(kinds(rnA.events, 'writePosition')).toEqual([{ type: 'writePosition', write: 1, anchor: anchor(5, false),
      fields: { fraction: 0.005, page: 5, readingNow: { locator: 'loc-5', page: 5, progress: 5_000 } } }]);
    expect(kinds(rnB.events, 'writePosition')).toEqual([]);
    await a.when('A follows B', () => rnA.session.state.holder?.id === b.id && rnA.session.state.lastAnchor?.reading === true);
    expect([rnA.session.state.isHolder, rnB.session.state.isHolder]).toEqual([false, true]);
    expect([rnA.session.state.writesPassivePosition, rnB.session.state.writesPassivePosition]).toEqual([false, true]);

    // B reads on; A, the former holder, publishes nothing more and mirrors B's page.
    const publishedByA = published(rnA.log, a.id).length;
    for (let page = 6; page <= 9; page++) rnB.session.update(place(page));
    await a.when('A mirrors page 9', () => rnA.session.state.lastAnchor?.page === 9);
    expect(published(rnA.log, a.id).length).toBe(publishedByA);

    // The person goes back to A: the role returns with B's place.
    const back = startOf(await rnA.session.requestReading());
    expect(back).toEqual({ source: { kind: 'passed', from: b.id }, anchor: anchor(9, false), publisher: b.id, lastKnown: false });
    const stoppedBack = canonical(anchor(9, false));
    expect(published(rnB.log, b.id).at(-1)).toBe(stoppedBack);
    expect(passedIn(rnA.log)).toEqual([stoppedBack]);
    await b.when('B stepped back', () => kinds(rnB.events, 'stepBack').length > 0);
    expect(kinds(rnB.events, 'stepBack').length).toBe(1);
    expect(kinds(rnB.events, 'writePosition').map(e => e.type === 'writePosition' && e.anchor)).toEqual([anchor(9, false)]);
    expect(kinds(rnA.events, 'stepBack').length).toBe(1);
    await b.when('B follows A again', () => rnB.session.state.holder?.id === a.id && rnB.session.state.lastAnchor?.reading === true);

    // All of that happened in one cell. In the other, on the same streams, nothing moved: A still plays, nobody was
    // told to pause, and neither now-playing claim store was written again.
    expect([npA.session.state.isHolder, npB.session.state.holder?.id]).toEqual([true, a.id]);
    expect([kinds(npA.events, 'pause'), kinds(npB.events, 'pause')]).toEqual([[], []]);
    expect(npB.session.state.lastAnchor?.positionMs).toBe(60_000);

    // A take. A reads on to page 12, and then its network is cut: one stream down takes both of A's cells off the air.
    for (let page = 10; page <= 12; page++) rnA.session.update(place(page));
    await b.when('B mirrors page 12', () => rnB.session.state.lastAnchor?.page === 12);
    const npStores = [stored(npA.store), stored(npB.store)];
    const npHolder = npB.session.state.holder?.id;
    a.network.down();
    await a.when('A\'s stream is down', () => !a.stream.live);
    rnA.session.update(place(14));
    // The person opens the book on B. A answers nothing, so B takes from the last anchor it applied.
    const taken = startOf(await rnB.session.requestReading());
    expect(taken).toEqual({ source: { kind: 'taken', from: a.id }, anchor: anchor(12, true), publisher: a.id, lastKnown: false });
    expect(rnB.session.state.isHolder).toBe(true);
    rnB.session.update(place(20));
    // The take changed reading-now only: now-playing has the holder it had, B did not become its holder, nobody was
    // told to pause, and neither now-playing claim store was touched.
    expect(npB.session.state.holder?.id).toBe(npHolder);
    expect([npA.session.state.isHolder, npB.session.state.isHolder]).toEqual([true, false]);
    expect([stored(npA.store), stored(npB.store)]).toEqual(npStores);
    expect([kinds(npA.events, 'pause'), kinds(npB.events, 'pause')]).toEqual([[], []]);

    // A comes back: in reading-now it yields, steps back once more, is asked to write the place it reached, and B's
    // application is offered that place. In now-playing it is still the holder.
    a.network.restore();
    a.stream.retryNow();
    await a.when('A yields in reading-now', () => rnA.session.state.holder?.id === b.id && !rnA.session.state.isHolder, 30_000);
    expect(kinds(rnA.events, 'stepBack').map(e => e.type === 'stepBack' && e.reason.kind)).toEqual(['passed', 'displaced']);
    expect(kinds(rnA.events, 'writePosition').map(e => e.type === 'writePosition' && e.anchor).at(-1)).toEqual(anchor(14, false));
    await b.when('B is offered A\'s place', () => kinds(rnB.events, 'otherState').some(e => e.type === 'otherState' && e.anchor?.page === 14 && e.from.id === a.id), 30_000);
    await a.when('A mirrors B', () => rnA.session.state.lastAnchor?.page === 20);
    expect(kinds(rnB.events, 'stepBack').length).toBe(1);
    await b.when('now-playing still has A', () => npB.session.state.holder?.id === a.id && npA.session.state.isHolder, 30_000);
    expect([kinds(npA.events, 'pause'), kinds(npB.events, 'pause')]).toEqual([[], []]);
    expect(stored(npB.store)).toEqual(npStores[1]!);
  } finally {
    for (const s of closing) s.close();
    await w.stop();
  }
}, 180_000);

test('here keeps this device\'s place and offers the holder\'s; continue opens at the holder\'s place', async () => {
  const w = await world(host, { namespaces: BOTH });
  const { a, b } = w;
  const closing: { close(): void }[] = [];
  try {
    a.startStream(); b.startStream();
    await a.when('A\'s stream is live', () => a.stream.live);
    await b.when('B\'s stream is live', () => b.stream.live);
    const rnA = await openReading(a, 'Phone'); const rnB = await openReading(b, 'Tablet');
    closing.push(rnA.session, rnB.session);
    await a.when('A\'s cell is available', () => rnA.session.state.availability.kind === 'available');
    await b.when('B\'s cell is available', () => rnB.session.state.availability.kind === 'available');
    expect((await rnA.session.requestReading()).kind).toBe('read');
    rnA.session.update(place(5));
    await b.when('B mirrors page 5', () => rnB.session.state.lastAnchor?.page === 5);

    // The person turns to page 30 on B, a follower: deliberate navigation, for the place B is at.
    rnB.session.update(place(30));
    const here = startOf(await rnB.session.requestReading({ intent: 'here' }));
    expect(here).toEqual({ source: { kind: 'here' }, anchor: anchor(30, true), publisher: b.id, lastKnown: false });
    // The holder's place is not dropped: A is asked to write it, and B's application is offered it.
    await a.when('A stepped back', () => kinds(rnA.events, 'stepBack').length === 1);
    expect(kinds(rnA.events, 'writePosition').map(e => e.type === 'writePosition' && e.anchor)).toEqual([anchor(5, false)]);
    expect(kinds(rnB.events, 'otherState')).toEqual([{ type: 'otherState', anchor: anchor(5, false), from: { id: a.id, label: 'Phone', isThisDevice: false } }]);
    expect(passedIn(rnB.log)).toEqual([canonical(anchor(5, false))]);
    await a.when('the cell holds B\'s place', () => rnA.session.state.holder?.id === b.id && rnA.session.state.lastAnchor?.page === 30);
    expect(rnA.session.state.lastAnchor).toEqual(anchor(30, true));

    // The person opens the book on A again without saying where: `continue`, the default, opens at B's place.
    rnA.session.update(place(5, false));
    const again = startOf(await rnA.session.requestReading());
    expect(again).toEqual({ source: { kind: 'passed', from: b.id }, anchor: anchor(30, false), publisher: b.id, lastKnown: false });
    expect(kinds(rnA.events, 'otherState')).toEqual([]);
    await b.when('B stepped back', () => kinds(rnB.events, 'stepBack').length === 1);
    expect(kinds(rnB.events, 'writePosition').map(e => e.type === 'writePosition' && e.anchor)).toEqual([anchor(30, false)]);
  } finally {
    for (const s of closing) s.close();
    await w.stop();
  }
}, 120_000);

test('a place read while cut off is written when the device comes back as a follower, before continue replaces it', async () => {
  const w = await world(host, { namespaces: BOTH });
  const { a, b } = w;
  const closing: { close(): void }[] = [];
  try {
    a.startStream(); b.startStream();
    await a.when('A\'s stream is live', () => a.stream.live);
    await b.when('B\'s stream is live', () => b.stream.live);
    const rnA = await openReading(a, 'Phone'); const rnB = await openReading(b, 'Tablet');
    closing.push(rnA.session, rnB.session);
    await a.when('A\'s cell is available', () => rnA.session.state.availability.kind === 'available');
    await b.when('B\'s cell is available', () => rnB.session.state.availability.kind === 'available');
    expect((await rnA.session.requestReading()).kind).toBe('read');
    rnA.session.update(place(5));
    await b.when('B mirrors page 5', () => rnB.session.state.lastAnchor?.page === 5);

    // B loses its network. The person opens the book there: handoff is unavailable, so B reads locally from the
    // last place it knew, on to page 30. B is the writer of its own place now, with a write due in five minutes.
    b.network.down();
    await b.when('B\'s stream is down', () => !b.stream.live);
    const local = await rnB.session.requestReading();
    expect(local).toEqual({ kind: 'readLocally', reason: { kind: 'streamDown' }, start: { source: { kind: 'local' }, anchor: anchor(5, true), publisher: a.id, lastKnown: false } });
    for (const page of [28, 29, 30]) rnB.session.update(place(page));
    expect(rnB.session.state.writesPassivePosition).toBe(true);
    expect(kinds(rnB.events, 'writePosition')).toEqual([]);

    // The network returns long before that write is due. B is a follower of A's book again and no longer its
    // writer: the pending write is not dropped, it is asked for now.
    b.network.restore();
    b.stream.retryNow();
    await b.when('B is asked to write page 30', () => kinds(rnB.events, 'writePosition').length === 1, 30_000);
    expect(kinds(rnB.events, 'writePosition').map(e => e.type === 'writePosition' && e.anchor)).toEqual([anchor(30, true)]);
    await b.when('B follows A again', () => rnB.session.state.holder?.id === a.id && rnB.session.state.writesPassivePosition === false, 30_000);

    // The person opens the book afresh on B: `continue` replaces B's place with A's. Page 30 was never the cell's
    // state and is offered to nobody; it is not lost, because it was written first, once.
    const start = startOf(await rnB.session.requestReading());
    expect(start).toEqual({ source: { kind: 'passed', from: a.id }, anchor: anchor(5, false), publisher: a.id, lastKnown: false });
    expect(kinds(rnB.events, 'writePosition').length).toBe(1);
    expect(kinds(rnB.events, 'otherState')).toEqual([]);

    // Two requests waiting together: the person turns to page 40 on A (`here`), then opens the book afresh
    // (`continue`) before the role arrives. The latest decides; both are answered alike; page 40 is written first.
    rnA.session.update(place(40));
    const [first, second] = await Promise.all([rnA.session.requestReading({ intent: 'here' }), rnA.session.requestReading()]);
    expect(first).toEqual(second);
    expect(startOf(second).source).toEqual({ kind: 'passed', from: b.id });
    expect(kinds(rnA.events, 'writePosition').map(e => e.type === 'writePosition' && e.anchor).at(-1)).toEqual(anchor(40, true));
  } finally {
    for (const s of closing) s.close();
    await w.stop();
  }
}, 120_000);

test('a member entitled to one namespace cannot join the other cell, and its own cell works', async () => {
  // A may write both namespaces; B asked for, and was approved with, `listening.podcasts` only.
  const w = await world(host, { namespaces: BOTH, secondNamespaces: ['listening.podcasts'] });
  const { a, b } = w;
  const closing: { close(): void }[] = [];
  try {
    a.startStream(); b.startStream();
    await a.when('A\'s stream is live', () => a.stream.live);
    await b.when('B\'s stream is live', () => b.stream.live);
    const npA = await openListening(a, 'Phone'); const npB = await openListening(b, 'Tablet');
    const rnA = await openReading(a, 'Phone'); const rnB = await openReading(b, 'Tablet');
    closing.push(npA.session, npB.session, rnA.session, rnB.session);
    await a.when('A\'s cells are available', () => npA.session.state.availability.kind === 'available' && rnA.session.state.availability.kind === 'available');
    await b.when('B\'s now-playing is available', () => npB.session.state.availability.kind === 'available');

    // B could not join reading-now, and a request reads locally.
    await b.when('B\'s reading-now says why', () => rnB.session.state.availability.kind === 'unavailable');
    expect(rnB.session.state.availability).toEqual({ kind: 'unavailable', reason: { kind: 'notEntitled' } });
    expect(await rnB.session.requestReading()).toEqual({ kind: 'readLocally', reason: { kind: 'notEntitled' } });
    // It writes no passive position either: it cannot write records of that namespace.
    rnB.session.update(place(3));
    rnB.session.flush();
    expect(kinds(rnB.events, 'writePosition')).toEqual([]);

    // Its own cell works with A, and A's reading-now works alone.
    expect((await npA.session.requestPlayback()).kind).toBe('play');
    npA.session.update({ episode: 'ep-1', show: 'show-1', positionMs: 1_000, ratePermille: 1_000, playing: false });
    await b.when('B follows A in now-playing', () => npB.session.state.holder?.id === a.id);
    const outcome = await npB.session.requestPlayback();
    expect(outcome.kind).toBe('play');
    await a.when('A paused', () => kinds(npA.events, 'pause').length === 1);
    expect((await rnA.session.requestReading()).kind).toBe('read');
    rnA.session.update(place(7));
    await a.when('A holds reading-now at page 7', () => rnA.session.state.isHolder && rnA.session.state.localAnchor?.page === 7);
    // Nothing of reading-now reached B.
    expect(rnB.session.state.lastAnchor).toBeUndefined();
    expect(rnB.session.state.holder).toBeUndefined();
  } finally {
    for (const s of closing) s.close();
    await w.stop();
  }
}, 120_000);
