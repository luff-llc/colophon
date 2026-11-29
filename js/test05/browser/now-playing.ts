// The now-playing kit in a real page, with its claim in IndexedDB (privateClaimStore over IndexedDBPrivateStore) and the
// system clock. Two real tabs of the same app (the harness opens the second): the tab opened second owns the claim
// store and the first is told to pause once. Then two members over an in-page carrier: A hands playback to B at the
// exact position; a second instance on B's database supersedes B; and the page life cycle hook closes the session on an
// unloading pagehide.
import { accountOf, privateClaimStore, type CellCarrier, type StreamCell } from '../../src/hosts/index.js';
import { ColophonSession, glue, IndexedDBMedium, IndexedDBPrivateStore, init, WebCryptoDeviceSecrets, WebCryptoKeyProvider, WebCryptoKeyStore } from '../../src/session/index.js';
import { attachNowPlayingLifecycle, NowPlayingSession, NowPlayingTabLease, type NowPlayingEvent } from '../../src/listening/index.js';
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

/** The `role` of the page when it is opened as the player-lease case's other tab. */
export const NOW_PLAYING_LEASE_TAB = 'now-playing-lease';
/**
 * The other tab of the lease case: it takes the player lease, reports when it holds it and when it loses it, and takes
 * it again when asked. Reports go over their own channel (and to the harness's log).
 */
export async function nowPlayingLeaseTab(tag: string): Promise<void> {
  const reports = new BroadcastChannel(`colophon-np-lease-report-${tag}`);
  const say = (message: Record<string, unknown>): void => {
    const m = { ...message, visibility: document.visibilityState };
    reports.postMessage(m);
    void fetch('/control/log', { method: 'POST', body: JSON.stringify({ line: JSON.stringify(m) }) }).catch(() => {});
  };
  const lease = new NowPlayingTabLease({ name: `colophon-np-lease-${tag}` });
  // Losing the lease is where a player pauses; this tab only says so.
  lease.onLost(() => say({ lost: true }));
  reports.onmessage = event => {
    const m = event.data as { acquire?: boolean; ping?: number; busy?: number };
    if (m.acquire) void lease.acquire().then(() => say({ holds: true }));
    if (m.ping !== undefined) say({ pong: m.ping });
    // Unresponsive: this tab's thread is held, so it runs nothing else meanwhile (as a frozen tab).
    if (m.busy !== undefined) { const end = performance.now() + m.busy; while (performance.now() < end) { /* held */ } say({ unblocked: true }); }
  };
  await lease.acquire();
  say({ holds: true, locks: typeof navigator.locks?.request === 'function' });
}

export async function nowPlayingCases(run: (name: string, body: () => Promise<void>) => Promise<void>, control: Control): Promise<void> {
  await run('the player lease between two real tabs: a hidden holder pauses before the newcomer holds; an unresponsive one is taken over and pauses when it runs again', async () => {
    const tag = crypto.randomUUID().slice(0, 8);
    const reports = new BroadcastChannel(`colophon-np-lease-report-${tag}`);
    const heard: Record<string, unknown>[] = [];
    reports.onmessage = event => { heard.push(event.data as Record<string, unknown>); };
    const lease = new NowPlayingTabLease({ name: `colophon-np-lease-${tag}`, ackMs: 500 });
    let tab: string | undefined;
    try {
      tab = (await control<{ id: string }>('tab', { path: `/?role=${NOW_PLAYING_LEASE_TAB}.${tag}` })).id;
      await until('the other tab holds the lease', () => heard.some(m => m.holds === true), 30_000);
      assert(heard.find(m => m.holds === true)?.locks === true, 'the browser has Web Locks');
      // Throttled: this page comes to the front, so the holder is a hidden tab; it is asked, pauses, and lets go first.
      await control('front');
      const lostBefore = heard.filter(m => m.lost === true).length;
      await lease.acquire();
      const lostAt = heard.filter(m => m.lost === true).length;
      equal(lostAt, lostBefore + 1, 'the hidden holder paused before this tab held the lease');
      const holderVisibility = String(heard.filter(m => m.lost === true).at(-1)?.visibility);
      // The other tab takes the lease back (this one is told and pauses), then it is frozen.
      let lostHere = 0;
      lease.onLost(() => { lostHere++; });
      reports.postMessage({ acquire: true });
      await until('the other tab holds again', () => heard.filter(m => m.holds === true).length === 2 && lostHere === 1, 15_000);
      // A frozen tab, if the browser freezes it: DevTools' lifecycle override. Recorded, not relied on: a tab that holds a
      // Web Lock may not be frozen.
      await control('tab-lifecycle', { id: tab, state: 'frozen' });
      await sleep(500);
      reports.postMessage({ ping: 1 });
      await sleep(500);
      const froze = !heard.some(m => m.pong === 1);
      await control('tab-lifecycle', { id: tab, state: 'active' });
      await until('the tab answers again', () => heard.some(m => m.pong === 1), 15_000);
      // Unresponsive (its thread held for 2 s): it cannot answer the lease, which is taken after ackMs.
      reports.postMessage({ busy: 2_000 });
      await sleep(100);
      const blockedAt = heard.length;
      const started = performance.now();
      await lease.acquire();
      const waited = performance.now() - started;
      assert(waited >= 450, () => `an unresponsive holder cannot answer: this tab waited out ackMs (${Math.round(waited)} ms)`);
      equal(heard.length, blockedAt, 'nothing came from the unresponsive tab before this tab held the lease');
      await until('the tab, running again, knows it lost the lease', () => heard.slice(blockedAt).some(m => m.lost === true), 15_000);
      const after = heard.slice(blockedAt).map(m => m.lost === true ? 'lost' : m.unblocked === true ? 'unblocked' : '?');
      equal(after.indexOf('lost') >= 0, true, `the old holder paused when it ran again (${after.join(', ')})`);
      assert(lease.held, 'this tab still holds the lease');
      console.log(`now-playing lease: hidden holder paused before the hand-over; unresponsive holder taken over after ${Math.round(waited)} ms and paused when it ran again (${after.join(', ')}); DevTools freeze ${froze ? 'stopped' : 'did not stop'} a tab holding the lock; the first holder was ${holderVisibility} when it paused`);
    } finally {
      lease.close();
      reports.close();
      if (tab !== undefined) await control('tab-close', { id: tab }).catch(() => undefined);
      // The cases after this one need the page in front (WebAuthn asks for focus).
      await control('front').catch(() => undefined);
    }
  });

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
