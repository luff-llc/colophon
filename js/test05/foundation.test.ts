// The library foundation in a page: writes that wait, one library for every tab, background work that follows the page,
// an open that reads what it needs, reasons in the core's words, test libraries that end, and one journey for another library.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import {
  attachPageEvents, ColophonSession, findLibraries, glue, HomeTransportError, init, Library, LibraryJourney, LibraryOutbox, LibraryScheduler, MemoryDeviceSecrets, MemoryMedium, MemoryPrivateStore, reasonInfo, reasonWords, SessionError,
  WebCryptoKeyProvider, type AsyncKeyProvider, type HomeConfiguration, type HomeTransport, type LibraryReason, type LibraryReasonInfo, type MediumWrite, type RecordMedium, type SessionConfiguration, type WriteReceipt,
} from '../src/session/index.js';
import { settle } from './journey.ts';
import { BunRelayHost, repository } from './relay-bun.ts';
import { admitted, Device, equal, note, RelayHome, sleep } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { BunRelayHost.module(); await init(); });
afterAll(async () => { await host.stopAll(); });

/** What one browser keeps for one site: it outlives the page. */
class Site {
  readonly privateStore = Object.assign(new MemoryPrivateStore(), { name: `site-${crypto.randomUUID()}` });
  readonly secrets = new MemoryDeviceSecrets();
  readonly pages: Library[] = [];
  private constructor(readonly medium: MemoryMedium, readonly member: AsyncKeyProvider, readonly owner: AsyncKeyProvider) {}
  static async make(): Promise<Site> { return new Site(new MemoryMedium(), await WebCryptoKeyProvider.generate(), await WebCryptoKeyProvider.generate()); }
  configuration(more: Partial<SessionConfiguration> = {}): SessionConfiguration {
    return { memberLabel: 'A page', namespaces: ['notes'], medium: this.medium, privateStore: this.privateStore, deviceSecrets: this.secrets, keys: this.member, ownerController: this.owner,
      homes: [], createWithoutHome: true, ...more };
  }
  page(more: Partial<SessionConfiguration> = {}, open?: () => Promise<void>): Library {
    const page = new Library({ privateStore: this.privateStore, deviceSecrets: this.secrets, open: async scheduler => { await open?.(); return new ColophonSession({ ...this.configuration(more), scheduler }); } });
    this.pages.push(page);
    return page;
  }
  close(): void { for (const page of this.pages) page.close(); }
}
const put = (id: string, text = id) => ({ namespace: 'notes', kind: 'note.put', payloadJson: JSON.stringify({ id, text }) });
/** A notebook, which the notes fold shows. */
const notebook = (session: ColophonSession, id: string): Promise<WriteReceipt> => session.perform({ namespace: 'notes', kind: 'createNotebook', payloadJson: JSON.stringify({ id, title: `Notebook ${id}` }) }, session.observedRevision);
const notebooks = async (session: ColophonSession): Promise<string[]> => (JSON.parse(await session.query('notes', 'read')) as { notebooks: { id: string }[] }).notebooks.map(n => n.id).sort();
async function until(what: string, ready: () => boolean | Promise<boolean>): Promise<void> {
  for (let n = 0; n < 200; n++) { if (await ready()) return; await sleep(50); }
  throw new Error(`waited too long: ${what}`);
}
async function relayHome(base = `https://home.test/v1/accounts/base-${crypto.randomUUID().slice(0, 8)}`): Promise<{ relay: RelayHome; home: HomeConfiguration }> {
  const relay = await RelayHome.make(host, base);
  return { relay, home: { endpoint: `${relay.base}/`, transport: relay.transport(), request: async account => { await relay.start(account, []); return relay.memberRequest(account); } } };
}

test('a write made before the library opens and offline survives a reload and is sent once', async () => {
  const site = await Site.make();
  const { relay, home } = await relayHome();
  try {
    const making = new ColophonSession(site.configuration({ homes: [home] }));
    await making.create();
    equal(making.phase.kind, 'ready', 'the library is made');
    making.shutdown();

    // The library never opens in this page: the change is kept all the same, and nothing readable of it is on disk.
    const first = site.page({}, () => new Promise(() => {}));
    const early = await first.write(put('early', 'a private line'));
    expect(early.fate).toEqual({ kind: 'waiting' });
    const stored = await Promise.all((await site.privateStore.list('outbox-')).map(name => site.privateStore.read(name)));
    equal(stored.length, 1, 'one change, one file');
    expect(new TextDecoder('latin1').decode(stored[0])).not.toContain('private line');
    first.close();

    // A page with no network: it goes into the library here, and the page says what keeps it from the home.
    const offline: HomeTransport = { send: async () => { throw new HomeTransportError('offline', 'offline'); } };
    const second = site.page({ homes: [{ ...home, transport: offline }] });
    await second.ready();
    const late = await second.writeAndWait(put('late'));
    equal(late.kind, 'applied', 'a write offline is in the library on this device');
    await until('the reason', async () => { const waiting = await second.outbox.waiting(); return waiting.length === 2 && waiting.every(item => item.why?.code === 'offline'); });
    equal(await admitted(second.session!), 2, 'both changes are in the library');
    second.close();

    const third = site.page({ homes: [home] });
    await third.ready();
    await until('both to be sent', async () => (await third.outbox.waiting()).length === 0);
    equal(await admitted(third.session!), 2, 'nothing was made twice');
    expect(await site.privateStore.list('outbox-')).toEqual([]);

    // Somebody else at the same home reads each of them once.
    const other = await Device.make({ medium: site.medium.copy(path => path.startsWith('authority/')), member: site.member, homes: [{ endpoint: `${relay.base}/`, transport: relay.transport() }] });
    await other.session.restore();
    await settle(other);
    equal(await admitted(other.session), 2, 'the home has both, once');
    other.close();
  } finally { site.close(); }
}, 120_000);

test('a page that stops between the store taking a change and the note of it does not make it twice', async () => {
  const site = await Site.make();
  try {
    const making = new ColophonSession(site.configuration());
    await making.create();
    making.shutdown();
    let break_ = true;
    const inner = site.medium;
    const medium: RecordMedium = { listing: () => inner.listing(), read: path => inner.read(path), readBlob: path => inner.readBlob(path), changes: listener => inner.changes(listener),
      write: async (writes: readonly MediumWrite[]) => {
        await inner.write(writes);
        if (break_ && writes.some(w => w.path.startsWith('ops/'))) { break_ = false; throw new Error('the page was closed'); }
      } };
    const first = site.page({ medium });
    await first.write(put('once'));
    await until('the interrupted write', () => !break_);
    first.close();
    const second = site.page();
    await second.ready();
    await until('the change to settle', async () => (await second.outbox.waitingCount()) === 0);
    equal(await admitted(second.session!), 1, 'made once');
  } finally { site.close(); }
}, 60_000);

test('an attempt that fails after the store took the change does not make it twice, or refuse it', async () => {
  const site = await Site.make();
  try {
    const making = new ColophonSession(site.configuration());
    await making.create();
    making.shutdown();
    const page = site.page();
    const { session } = await page.ready();
    const perform = session.performKeeping.bind(session);
    let fail: SessionError | undefined;
    session.performKeeping = async (...args) => {
      const receipt = await perform(...args);
      if (fail) { const error = fail; fail = undefined; throw error; }
      return receipt;
    };
    fail = new SessionError('destinationChanged');
    equal((await page.writeAndWait(put('everyday'))).kind, 'applied', 'an everyday change is found in the store');
    equal(await admitted(session), 1, 'made once');
    fail = new SessionError('destinationChanged');
    equal((await page.writeAndWait(put('fenced'), { observed: session.observedRevision })).kind, 'applied', 'a fenced change that was made is not called refused');
    fail = new SessionError('invalidCommand');
    equal((await page.writeAndWait(put('late error'))).kind, 'applied', 'nor is one whose attempt ended in a final error');
    equal(await admitted(session), 3, 'three changes, each made once');
  } finally { site.close(); }
}, 60_000);

test('a kept change that can no longer be read is told as refused, and stays until it is dismissed', async () => {
  const store = new MemoryPrivateStore(), secrets = new MemoryDeviceSecrets();
  const before = new LibraryOutbox(store, secrets);
  const lost = await before.add(put('lost'));
  before.close();
  await secrets.remove('colophon.outbox');
  const after = new LibraryOutbox(store, secrets);
  const told: string[] = [];
  after.subscribe(change => told.push(`${change.id} ${change.fate.kind}`));
  const [item, ...rest] = await after.waiting();
  expect(rest).toEqual([]);
  expect(item).toMatchObject({ id: lost.id, namespace: '', kind: '', fate: { kind: 'refused', reason: { code: 'storageUnavailable' } } });
  expect(Math.abs(Date.now() - item!.madeMs)).toBeLessThan(60_000);
  expect(told).toEqual([`${lost.id} refused`]);
  equal((await after.add(put('next'))).fate.kind, 'waiting', 'a new change is taken');
  equal((await store.list('outbox-')).length, 2, 'the unreadable file is kept');
  await after.dismiss(lost.id);
  expect((await after.waiting()).map(i => i.fate.kind)).toEqual(['waiting']);
  equal((await store.list('outbox-')).length, 1, 'dismissed, it is gone');
  after.close();
});

test('two tabs share one outbox: every change is made once, and a newer position replaces a waiting one', async () => {
  const site = await Site.make();
  try {
    const making = new ColophonSession(site.configuration());
    await making.create();
    making.shutdown();
    const closed = site.page({}, () => new Promise(() => {}));
    const position = await closed.write(put('position', '1'), { coalescing: 'position' });
    await closed.write(put('position', '2'), { coalescing: 'position' });
    equal(closed.outbox.fate(position.id)?.kind, 'replaced', 'the older position gave way');
    const tabs = [site.page(), site.page()];
    await Promise.all(tabs.map(tab => tab.ready()));
    const fates = await Promise.all(tabs.flatMap((tab, t) => [0, 1, 2].map(n => tab.writeAndWait(put(`${t}-${n}`)))));
    expect(fates.map(f => f.kind)).toEqual(Array(6).fill('applied'));
    await tabs[0]!.session!.refresh();
    equal(await admitted(tabs[0]!.session!), 7, 'six notes and one position');
  } finally { site.close(); }
}, 60_000);

test('a hidden page keeps no timer, and coming back runs what is due', async () => {
  const page = Object.assign(new EventTarget(), { visibilityState: 'visible' });
  const window = new EventTarget();
  const scheduler = new LibraryScheduler();
  const events = attachPageEvents(scheduler, { document: page, window });
  const ran: string[] = [];
  const job = scheduler.register('poll', ['foreground', 'networkChange'], trigger => { ran.push(trigger); return { afterMs: 5 }; });
  try {
    scheduler.run(job, 'foreground');
    await until('it repeats while shown', () => ran.filter(t => t === 'time').length > 1);
    page.visibilityState = 'hidden'; page.dispatchEvent(new Event('visibilitychange'));
    await scheduler.settled(job);
    expect(scheduler.timers).toEqual([]);
    const hidden = ran.length;
    await sleep(40);
    equal(ran.length, hidden, 'nothing runs while hidden');
    page.visibilityState = 'visible'; page.dispatchEvent(new Event('visibilitychange'));
    await scheduler.settled(job);
    equal(ran[hidden], 'foreground', 'the return runs it at once');
    window.dispatchEvent(new Event('online'));
    await until('back online', () => ran.includes('networkChange'));
  } finally { events.detach(); scheduler.stop(); }
});

test('an open shows its first rows from the saved copy without reading the history', async () => {
  const site = await Site.make();
  try {
    const making = new ColophonSession(site.configuration());
    await making.create();
    for (const id of ['a', 'b', 'c']) await notebook(making, id);
    const rows = await making.query('notes', 'read');
    expect(await notebooks(making)).toEqual(['a', 'b', 'c']);
    await making.worker.saveCheckpoint(true);
    const files = await site.privateStore.list('saved-');
    await making.worker.saveCheckpoint(true);
    const kept = (await site.privateStore.list('saved-')).filter(name => name.endsWith('.part') && files.includes(name));
    expect(kept.length).toBeGreaterThan(0);
    making.shutdown();

    const read: string[] = [];
    const inner = site.medium;
    const medium: RecordMedium = { listing: () => inner.listing(), read: path => { read.push(path); return inner.read(path); }, readBlob: path => inner.readBlob(path), changes: listener => inner.changes(listener), write: writes => inner.write(writes) };
    const session = new ColophonSession(site.configuration({ medium }));
    await session.restore();
    equal(session.phase.kind, 'ready', 'it is open');
    equal(await session.query('notes', 'read'), rows, 'the first rows');
    expect(read.filter(path => path.startsWith('ops/'))).toEqual([]);
    await until('the records to load behind them', () => !session.worker.hasDeferredLoad);
    equal(await admitted(session), 3, 'and the whole library is there');
    session.shutdown();
  } finally { site.close(); }
}, 60_000);

test('every reason is the core\'s, with words for it', () => {
  const vectors = JSON.parse(readFileSync(`${repository}/conformance/device/reasons.json`, 'utf8')) as ({ reason: LibraryReason } & LibraryReasonInfo)[];
  for (const { reason, ...info } of vectors) {
    expect(reasonInfo(reason)).toEqual(info);
    const words = reasonWords(reason, 'Sepia', { nowMs: 1_700_000_000_000 });
    expect(words.title.length > 0 && words.line.length > 0).toBe(true);
  }
});

test('a test library ends on its signed day, and only a loopback or staging home may keep one', async () => {
  const expiresMs = Math.floor(Date.now() / 1000) * 1000 + 86_400_000;
  let asked = 0;
  const refused = await Device.make({ homes: [{ endpoint: 'https://home.test/v1/libraries/one/', transport: { send: async () => { asked++; throw new Error('contacted'); } }, request: async () => { asked++; throw new Error('contacted'); } }] });
  await expect(refused.session.create({ expiresMs })).rejects.toThrow();
  equal(asked, 0, 'an ordinary home is never asked');
  equal((refused.medium as MemoryMedium).listing().length, 0, 'and nothing was made');
  refused.close();

  const prefix = 'https://staging.test/v1/libraries/';
  const { home } = await relayHome(`${prefix}one`);
  const site = await Site.make();
  const made = { session: new ColophonSession(site.configuration({ homes: [home], stagingPrefix: prefix })) };
  await made.session.create({ expiresMs });
  equal(made.session.phase.kind, 'ready', made.session.lastError ?? '');
  equal(made.session.testLibraryEndsMs, expiresMs, 'the end is signed into it');
  made.session.shutdown();
}, 60_000);

test('another library comes in as one journey, and can be taken out again', async () => {
  const earlier = { session: new ColophonSession((await Site.make()).configuration()) };
  const kept = { session: new ColophonSession((await Site.make()).configuration({ namespaces: ['notes', 'library.devices'], memberKind: glue.AccountMemberKind.Device })) };
  const keys = new Map<string, AsyncKeyProvider>();
  let journey: LibraryJourney | undefined;
  try {
    await earlier.session.create(); await kept.session.create();
    await notebook(earlier.session, 'x'); await notebook(earlier.session, 'y'); await notebook(kept.session, 'z');
    journey = new LibraryJourney({ earlier: earlier.session, kept: kept.session, namespaces: ['notes'], label: 'Sepia on the web',
      importKey: async scope => { const key = keys.get(scope) ?? await WebCryptoKeyProvider.generate(); keys.set(scope, key); return key; } });
    let state = await journey.check();
    equal(state.step.kind, 'found', JSON.stringify(state));
    state = await journey.notNow();
    equal(state.step.kind, 'notNow', JSON.stringify(state));
    state = await journey.bringIn(state.plan!);
    equal(state.failure, undefined, JSON.stringify(state));
    equal(state.step.kind, 'broughtIn', JSON.stringify(state));
    equal(state.working, 'kept', 'the app works on the kept library now');
    expect(await notebooks(kept.session)).toEqual(['x', 'y', 'z']);
    const plan = await journey.takeOutPlan();
    equal(Object.values(plan.counts).reduce((a, b) => a + b, 0), 2, 'two to take out');
    state = await journey.takeOut(plan);
    equal(state.failure, undefined, JSON.stringify(state));
    equal(state.working, 'earlier', 'back on the earlier library');
    expect(await notebooks(kept.session)).toEqual(['z']);
    expect(await notebooks(earlier.session)).toEqual(['x', 'y']);
  } finally { journey?.close(); earlier.session.shutdown(); kept.session.shutdown(); }
}, 120_000);

test('two libraries are found, asked about once, and the newest change of each thing stands', async () => {
  const day = 86_400_000, start = Date.now() - 10 * day;
  let now = start;
  const site = async (more: string[] = []) => (await Site.make()).configuration({ namespaces: ['listening.podcasts', ...more], now: () => now, ...(more.length > 0 ? { memberKind: glue.AccountMemberKind.Device } : {}) });
  const podcasts = new ColophonSession(await site()), home = new ColophonSession(await site(['library.devices']));
  const keys = new Map<string, AsyncKeyProvider>();
  let journey: LibraryJourney | undefined;
  const say = async (session: ColophonSession, kind: string, payload: Record<string, unknown>) => { now += 60_000; await session.perform({ namespace: 'listening.podcasts', kind, payloadJson: JSON.stringify(payload) }, session.observedRevision); };
  const episode = async (session: ColophonSession, id: string) => (JSON.parse(await session.query('listening.podcasts', 'episode', JSON.stringify({ id }))) as { value: { row: Record<string, unknown> } }).value.row;
  try {
    await podcasts.create(); await home.create();
    for (const session of [podcasts, home]) await say(session, 'follow', { id: 'show', url: 'https://pod.example/feed', title: 'A show' });
    await say(podcasts, 'setState', { id: 'a', show: 'show', consumption: 'inProgress' });
    await say(home, 'setState', { id: 'a', show: 'show', consumption: 'completed' });
    await say(home, 'position', { id: 'b', show: 'show', seconds: 600 });
    await say(podcasts, 'position', { id: 'b', show: 'show', seconds: 30, seek: true });
    await say(podcasts, 'position', { id: 'c', show: 'show', seconds: 5 });
    now += day;

    const seen = [{ library: podcasts.libraryId!, name: 'Podcasts', apps: ['Taupe'] }, { library: home.libraryId!, name: 'Home', apps: ['Tawny', 'Sepia'] }];
    const [pair] = findLibraries(seen);
    expect(pair).toEqual({ earlier: podcasts.libraryId!, kept: home.libraryId!, because: 'moreApps' });
    expect(findLibraries(seen, [{ ...pair!, choice: 'notNow' }])).toEqual([]);

    journey = new LibraryJourney({ earlier: podcasts, kept: home, namespaces: ['listening.podcasts'], label: 'Taupe on the web',
      importKey: async scope => { const key = keys.get(scope) ?? await WebCryptoKeyProvider.generate(); keys.set(scope, key); return key; } });
    const names = { earlier: { name: 'Podcasts' }, kept: { name: 'Home' }, because: pair!.because };
    equal(journey.offer(names), undefined, 'nothing is known before a look');
    let state = await journey.check();
    const offer = journey.offer(names)!;
    expect([offer.form, offer.primary, offer.secondary]).toEqual(['oneTap', 'Combine', 'Not Now']);
    expect(state.plan!.merge).toEqual({ inBoth: 3, newestHere: 1, newestThere: 1, fromEach: 0, queuesJoined: 0, toPick: 0 });
    state = await journey.bringIn(state.plan!);
    equal(state.failure, undefined, JSON.stringify(state));
    equal(state.step.kind, 'broughtIn', JSON.stringify(state));
    expect(journey.offer(names)!.form).toBe('done');
    equal((await episode(home, 'a')).consumption, 'completed', 'finished here later than it was begun there');
    equal((await episode(home, 'b')).seconds, 30, 'moved back there later than here');
    equal((await episode(home, 'c')).seconds, 5, 'only there');

    state = await journey.takeOut(await journey.takeOutPlan());
    equal(state.failure, undefined, JSON.stringify(state));
    expect((await episode(home, 'a')).consumption).toBe('completed');
    equal((await episode(home, 'b')).seconds, 600, 'as it was');
  } finally { journey?.close(); podcasts.shutdown(); home.shutdown(); }
}, 120_000);
