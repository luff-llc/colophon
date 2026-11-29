// The now-playing kit in a real page: NowPlayingSession with its claim in IndexedDB (privateClaimStore over
// IndexedDBPrivateStore), two members over an in-page carrier with the system clock. A hands playback to B at the exact
// position; then a second instance of A's app over the same IndexedDB database (as a second tab would open it: its
// own connection, the same origin's database) supersedes the first, which is told to pause; and the page life cycle
// hook closes the session on an unloading pagehide.
import { accountOf, privateClaimStore, type CellCarrier, type StreamCell } from '../../src/hosts/index.js';
import { glue, IndexedDBPrivateStore } from '../../src/session/index.js';
import { attachNowPlayingLifecycle, NowPlayingSession, type NowPlayingEvent } from '../../src/listening/index.js';
import { approveByScan, assert, Device, equal, sleep } from '../support.ts';

/** Every frame one cell sends reaches every other attached cell, in order, a moment later. */
class PageCarrier {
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
const fast = (): string => JSON.stringify({ ...(JSON.parse(glue.session_default_policy()) as Record<string, unknown>), beatMs: 400, holderTimeoutMs: 1_500, askTimeoutMs: 300, presenceTimeoutMs: 1_500 });
async function until(what: string, condition: () => boolean, ms = 10_000): Promise<void> {
  const end = performance.now() + ms;
  while (!condition()) { if (performance.now() > end) throw new Error(`${what} did not happen within ${ms} ms`); await sleep(10); }
}

export async function nowPlayingCases(run: (name: string, body: () => Promise<void>) => Promise<void>): Promise<void> {
  await run('now-playing in a page: IndexedDB claims, a handoff at the exact position, a second tab supersedes the first, pagehide closes', async () => {
    const first = await Device.make({ namespaces: ['listening.podcasts'] });
    await first.session.create();
    const second = await Device.make({ medium: first.medium, namespaces: ['listening.podcasts'] });
    await second.session.restore();
    await approveByScan(second.session, first.session);
    await second.session.refresh();
    equal(second.session.phase.kind, 'ready', second.describe());
    const carrier = new PageCarrier();
    const dbA = `colophon-now-playing-a-${crypto.randomUUID().slice(0, 8)}`;
    const dbB = `colophon-now-playing-b-${crypto.randomUUID().slice(0, 8)}`;
    const connections: IndexedDBPrivateStore[] = [];
    const open = async (device: Device, db: string, label: string): Promise<{ session: NowPlayingSession; events: NowPlayingEvent[] }> => {
      const connection = new IndexedDBPrivateStore(db); connections.push(connection);
      const account = accountOf(device.session);
      const session = await NowPlayingSession.openWith({
        member: account.member, options: { label, cellPolicy: fast() },
        make: () => ({ account, carrier: carrier.view(), namespace: '', cell: '', store: privateClaimStore(connection, NowPlayingSession.storeName) }),
      });
      const events: NowPlayingEvent[] = [];
      session.on(e => events.push(e));
      return { session, events };
    };
    const a = await open(first, dbA, 'Tab one');
    const b = await open(second, dbB, 'Car');
    const sessions = [a.session, b.session];
    try {
      await until('both available', () => a.session.state.availability.kind === 'available' && b.session.state.availability.kind === 'available');
      equal((await a.session.requestPlayback()).kind, 'play', 'A takes the free cell');
      a.session.update({ episode: 'ep-1', show: 'show-1', positionMs: 60_000, ratePermille: 1_250, playing: true });
      a.session.positionProvider = () => ({ episode: 'ep-1', show: 'show-1', positionMs: 61_234, ratePermille: 1_250, playing: false });
      await until('B follows A', () => b.session.state.holder?.id === a.session.member && b.session.state.lastAnchor?.playing === true);
      const o = await b.session.requestPlayback();
      assert(o.kind === 'play' && o.start?.positionMs === 61_234 && o.start.source.kind === 'passed', () => `B starts from A's stopped position: ${JSON.stringify(o)}`);
      equal(a.events.filter(e => e.type === 'pause').length, 1, 'A paused once');
      await until('A follows B', () => a.session.state.holder?.id === b.session.member);
      // A's claim was written to IndexedDB through the fenced store.
      const held = await privateClaimStore(new IndexedDBPrivateStore(dbA), NowPlayingSession.storeName).load();
      assert(held !== undefined && typeof held.claim === 'string', 'A\'s claim is in IndexedDB');

      // B is the player now. A second instance of B's app (another tab of the same origin) opens over B's database.
      const tab = await open(second, dbB, 'Car (second tab)');
      sessions.push(tab.session);
      await until('the first instance is superseded', () => b.session.state.availability.kind === 'unavailable', 15_000);
      const reason = b.session.state.availability.kind === 'unavailable' ? b.session.state.availability.reason : undefined;
      assert(reason?.kind === 'cellFailed' && reason.reason === 'superseded', () => `superseded: ${JSON.stringify(reason)}`);
      const pauses = b.events.filter(e => e.type === 'pause');
      assert(pauses.length === 1 && pauses[0]?.type === 'pause' && pauses[0].reason.kind === 'superseded', () => `the superseded tab paused once: ${JSON.stringify(pauses)}`);
      // The superseded tab still plays locally if its user presses Play; it does not retry on its own.
      const local = await b.session.requestPlayback();
      equal(local.kind, 'playLocally', 'the superseded tab is never blocked');
      await until('the second tab is available', () => tab.session.state.availability.kind === 'available');

      // An unloading pagehide closes the session the hook is attached to.
      const detach = attachNowPlayingLifecycle(tab.session, { retryNow: () => {} });
      window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: false }));
      equal(JSON.stringify(tab.session.state.availability), JSON.stringify({ kind: 'unavailable', reason: { kind: 'closed' } }), 'pagehide closed the session');
      detach();
    } finally {
      for (const s of sessions) s.close();
      for (const c of connections) await c.close();
      first.close(); second.close();
    }
  });
}
