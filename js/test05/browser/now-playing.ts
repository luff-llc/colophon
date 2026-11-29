// The now-playing kit in a real page, with its claim in IndexedDB (privateClaimStore over IndexedDBPrivateStore) and the
// system clock. Two real tabs of the same app (the harness opens the second): the tab opened second owns the claim
// store and the first is told to pause once. Then two members over an in-page carrier: A hands playback to B at the
// exact position; a second instance on B's database supersedes B; and the page life cycle hook closes the session on an
// unloading pagehide.
import { accountOf, privateClaimStore, type CellCarrier, type StreamCell } from '../../src/hosts/index.js';
import { ColophonSession, glue, IndexedDBMedium, IndexedDBPrivateStore, init, WebCryptoDeviceSecrets, WebCryptoKeyProvider, WebCryptoKeyStore } from '../../src/session/index.js';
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

/** The `role` of the page when it is opened as the now-playing case's second tab. */
export const NOW_PLAYING_TAB = 'now-playing-tab';
type Control = <T>(path: string, body?: unknown) => Promise<T>;

/** A carrier that links up and carries nothing: the tabs' contest is decided by the claim store alone. */
const quietCarrier = (): CellCarrier => ({ attach: cell => { queueMicrotask(() => cell.linkUp()); }, detach: () => {}, sendSession: () => false });

/** A browser device whose every store is in this origin's IndexedDB (and CryptoKeys), so another tab can open it too. */
async function browserDevice(tag: string): Promise<{ session: ColophonSession; close(): Promise<void> }> {
  const medium = await IndexedDBMedium.open(`colophon-np-lib-${tag}`);
  const privateStore = new IndexedDBPrivateStore(`colophon-np-private-${tag}`);
  const keyStore = new WebCryptoKeyStore(`colophon-np-keys-${tag}`);
  const secrets = new WebCryptoDeviceSecrets(`colophon-np-device-${tag}`);
  const session = new ColophonSession({ memberLabel: 'Browser', namespaces: ['listening.podcasts'], medium, privateStore,
    keys: await WebCryptoKeyProvider.openOrCreate('member', keyStore), ownerController: await WebCryptoKeyProvider.openOrCreate('owner', keyStore),
    homes: [], createWithoutHome: true, deviceSecrets: secrets });
  return { session, close: async () => { session.shutdown(); medium.close(); await privateStore.close(); await keyStore.close(); await secrets.close(); } };
}
const openInTab = async (session: ColophonSession, tag: string, label: string): Promise<NowPlayingSession> => {
  const account = accountOf(session);
  return NowPlayingSession.openWith({
    member: account.member, options: { label, cellPolicy: fast() },
    make: () => ({ account, carrier: quietCarrier(), namespace: '', cell: '', store: privateClaimStore(new IndexedDBPrivateStore(`colophon-np-claims-${tag}`), NowPlayingSession.storeName) }),
  });
};

/**
 * The second tab: it restores the same account from the same databases, opens the cell over the same claim store,
 * reports to the first tab over a BroadcastChannel (only to report; the store decides), and closes when told. Its tag
 * rides in its one query parameter (`role=now-playing-tab.<tag>`): the DevTools endpoint that opens the tab takes the
 * URL as its whole query and keeps neither a second parameter nor a fragment.
 */
export async function nowPlayingSecondTab(tag: string): Promise<void> {
  const channel = new BroadcastChannel(`colophon-np-${tag}`);
  const say = (message: Record<string, unknown>): void => {
    channel.postMessage({ ...message, visibility: document.visibilityState });
    void fetch('/control/log', { method: 'POST', body: JSON.stringify({ line: JSON.stringify(message) }) }).catch(() => {});
  };
  say({ started: true, tag });
  try {
    await init('/colophon_wasm_bg.wasm');
    const device = await browserDevice(tag);
    await device.session.restore();
    device.session.stopSync();
    const session = await openInTab(device.session, tag, 'Tab two');
    await until('the second tab\'s cell is available', () => session.state.availability.kind === 'available', 15_000);
    say({ available: true, member: session.member, isHolder: session.state.isHolder, gated: session.state.gated });
    channel.onmessage = event => {
      if ((event.data as { close?: boolean }).close) { session.close(); void device.close().then(() => say({ closed: true })); }
    };
  } catch (error) {
    say({ error: error instanceof Error ? `${error.message}\n${error.stack ?? ''}` : String(error) });
  }
}

export async function nowPlayingCases(run: (name: string, body: () => Promise<void>) => Promise<void>, control: Control): Promise<void> {
  await run('now-playing in two real tabs: the tab opened second owns the IndexedDB claim store, and the first is told to pause once', async () => {
    const tag = crypto.randomUUID().slice(0, 8);
    const device = await browserDevice(tag);
    const channel = new BroadcastChannel(`colophon-np-${tag}`);
    const heard: Record<string, unknown>[] = [];
    channel.onmessage = event => { heard.push(event.data as Record<string, unknown>); };
    let tab: string | undefined;
    let session: NowPlayingSession | undefined;
    try {
      await device.session.create();
      device.session.stopSync();
      equal(device.session.phase.kind, 'ready', 'the account is created on browser storage');
      await device.session.flushCheckpoint();
      session = await openInTab(device.session, tag, 'Tab one');
      const events: NowPlayingEvent[] = [];
      session.on(e => events.push(e));
      const s = session;
      await until('the first tab is available', () => s.state.availability.kind === 'available');
      equal((await s.requestPlayback()).kind, 'play', 'the first tab takes the free cell');
      s.update({ episode: 'ep-1', show: 'show-1', positionMs: 1_000, playing: true });
      tab = (await control<{ id: string }>('tab', { path: `/?role=${NOW_PLAYING_TAB}.${tag}` })).id;
      await until('the second tab reports', () => heard.some(m => m.available === true || m.error !== undefined), 30_000);
      const report = heard.find(m => m.available === true || m.error !== undefined);
      assert(report?.available === true, () => `the second tab opened the cell: ${JSON.stringify(report)}`);
      equal(report.member, s.member, 'both tabs are the same member');
      await until('the first tab is superseded', () => s.state.availability.kind === 'unavailable', 20_000);
      const reason = s.state.availability.kind === 'unavailable' ? s.state.availability.reason : undefined;
      assert(reason?.kind === 'cellFailed' && reason.reason === 'superseded', () => `superseded: ${JSON.stringify(reason)}`);
      const pauses = events.filter(e => e.type === 'pause');
      assert(pauses.length === 1 && pauses[0]?.type === 'pause' && pauses[0].reason.kind === 'superseded', () => `the first tab paused once: ${JSON.stringify(pauses)}`);
      equal((await s.requestPlayback()).kind, 'playLocally', 'the superseded tab is never blocked');
      console.log(`now-playing two tabs: first tab ${document.visibilityState}, second tab ${String(report.visibility)} when it opened; superseded after the second tab reported`);
      channel.postMessage({ close: true });
      await until('the second tab closed its session', () => heard.some(m => m.closed === true), 10_000);
    } finally {
      session?.close();
      if (tab !== undefined) await control('tab-close', { id: tab }).catch(() => undefined);
      channel.close();
      await device.close();
    }
  });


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
      // The pause is given inside the call; the state follows once the close's effects have finished.
      await until('pagehide closed the session', () => JSON.stringify(tab.session.state.availability) === JSON.stringify({ kind: 'unavailable', reason: { kind: 'closed' } }));
      detach();
    } finally {
      for (const s of sessions) s.close();
      for (const c of connections) await c.close();
      first.close(); second.close();
    }
  });
}
