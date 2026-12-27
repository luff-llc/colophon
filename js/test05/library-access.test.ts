// What apps and agents may do, as a browser with a key of the library shows and changes it, over the real relay: nothing is
// given that the person was not shown.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { glue, init, type MemoryMedium } from '../src/session/index.js';
import { DAY, flowLibrary, HOUR } from './flow-library.ts';
import { authorityOnly } from './journey.ts';
import { BunRelayHost } from './relay-bun.ts';
import { admitted, Device, note } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });
const { Agent, App } = glue.AccountMemberKind;
const JOBS = [{ audience: 'https://jobs.example.com', purposes: ['jobs.read'] }];
const date = (ms: number): string => glue.account_format_date(BigInt(ms));

test('access that ended is given again as it was shown, services too, and not once it changed since', async () => {
  const { owner, clock, settle, join, flowOf, later, state, homes } = await flowLibrary(host);
  const flow = await flowOf(owner), end = clock() + HOUR;
  const helper = await join('Helper', { memberKind: Agent, services: JOBS, terms: { expires: date(end) } });
  await flow.devices.refresh();
  const row = () => flow.access.rows.find(r => r.name === 'Helper')!;
  expect(row()).toMatchObject({ isAgent: true, hasEnded: false, endsMs: end, services: JOBS });
  expect(flow.words.accessLines(row(), clock())).toEqual(['Reads notes', 'Changes notes', 'Signs for https://jobs.example.com — jobs.read', 'Access ends today']);

  // Read, and then it is given another part: a new end would give that too, which the person wasn't shown.
  const early = (await flow.access.review(row()))!;
  await owner.session.performAct('member.access', { member: row().id, records: [{ namespace: 'tasks', access: 'read' }] });
  later(2 * HOUR);
  await settle(owner);
  expect(await flow.access.giveAgain(early, clock() + DAY)).toBe('reviewAgain');
  expect(flow.state.notice).toEqual({ kind: 'couldNotFinish', cause: 'changedMeanwhile' });
  // The key that signs reads the grant again itself, whatever a screen passed on.
  await expect(owner.session.changeAccess(early, { expiresMs: clock() + DAY })).rejects.toMatchObject({ code: 'staleRevision' });
  const ended = row();
  expect(ended).toMatchObject({ hasEnded: true, services: [] });
  const shown = (await flow.access.review(ended))!;
  expect(shown.services).toMatchObject(JOBS);
  expect(flow.words.grant(shown, null).lines.slice(-2)).toEqual(['Signs for https://jobs.example.com — jobs.read', 'Until you remove it']);
  // A name in a grant is someone else's text: it can't add a line, turn the words around or close its quotes.
  const odd = { ...shown, services: [], records: [{ namespace: 'x”\nReads “notes', access: 'Write' as const, kinds: ['note.put\u202e\nUntil tomorrow'] }] };
  expect(flow.words.grant(odd, null).lines[0]).toBe('Changes “x" Reads "notes”, only note.put Until tomorrow');
  // Offline nothing is signed: the homes may know more.
  state.offline = true;
  expect(await flow.access.giveAgain(shown, clock() + DAY)).toBe('reviewAgain');
  expect(flow.state.notice).toEqual({ kind: 'couldNotFinish', cause: 'homeUnreachable' });
  state.offline = false;

  const until = clock() + DAY;
  expect(shown.records.map(r => r.namespace).sort()).toEqual(['notes', 'tasks']);
  expect(await flow.access.giveAgain(shown, until)).toBe('confirmed');
  expect(flow.state.notice).toBeUndefined();
  expect(row().hasEnded).toBe(false);
  expect(Math.abs(row().endsMs! - until)).toBeLessThan(1000);
  // The app has its access again, once it has the library's history as it is now. Fetching that by itself is another matter:
  // until it knows of the new end, its own engine signs no call to a home (`refused:expired`).
  const back = await Device.make({ now: clock, homes, label: 'Helper', medium: authorityOnly(owner.medium as MemoryMedium), member: helper.member, libraryNamespaces: ['notes', 'tasks'] });
  await back.session.restore(); back.session.stopSync();
  expect(await back.session.syncNow()).toBe(true);
  await back.session.refresh();
  expect(back.session.phase.kind).toBe('ready');
  await note(back.session, 'again');

  // A later end for access that still runs, and removing it.
  await flow.access.change((await flow.access.review(row()))!, { ends: null });
  expect(row().endsMs).toBeUndefined();
  await flow.access.remove(row());
  expect(flow.access.rows.some(r => r.name === 'Helper')).toBe(false);
  owner.close(); helper.close(); back.close();
}, 120_000);

test('access that must wait says until when, and is there once the change is finished', async () => {
  const { owner, clock, settle, slow, join, flowOf, later } = await flowLibrary(host);
  const flow = await flowOf(owner);
  const reader = await join('Reader', { memberKind: App, terms: { expires: date(clock() + 2 * HOUR) } });
  const row = () => flow.access.rows.find(r => r.name === 'Reader')!;
  // The library's own rules end it in 20 days at the latest: a later end is said, not signed.
  const limit = Math.floor(clock() / 1000) + 20 * DAY / 1000;
  await owner.session.performAct('member.limit', { member: row().id, scope: { notes: 'write' }, expires: limit });
  await settle(owner);
  await flow.access.change((await flow.access.review(row()))!, { ends: null });
  expect(flow.state.notice).toEqual({ kind: 'accessLimited', name: 'Reader', untilMs: limit * 1000 });

  await slow();
  later(3 * HOUR);
  await settle(owner);
  const until = clock() + 10 * DAY, review = (await flow.access.review(row()))!;
  expect(await flow.access.giveAgain(review, until)).toBe('waiting');
  expect(flow.state.notice).toMatchObject({ kind: 'accessWaiting', name: 'Reader' });
  expect(flow.words.notice(flow.state.notice!, clock())).toContain('finish it in Waiting Changes then.');
  expect(row().hasEnded).toBe(true);
  await settle(owner); later(2 * HOUR); await settle(owner);
  await flow.keys.finish(flow.keys.waiting[0]!);
  expect(flow.state.notice).toBeUndefined();
  expect(row().hasEnded).toBe(false);
  owner.close(); reader.close();
}, 120_000);

test('a device is given another part: it reads what was there and writes, never more than was asked, and loses it when removed', async () => {
  const { owner, clock, homes, settle, join, flowOf } = await flowLibrary(host);
  const flow = await flowOf(owner);
  await note(owner.session, 'before');
  const tablet = await join('Tablet', { asks: ['tasks'] });
  await flow.devices.refresh();
  const row = () => flow.devices.rows.find(d => d.name === 'Tablet')!;
  expect(flow.access.parts).toEqual(['notes', 'tasks']);
  const review = (await flow.access.review(row()))!;
  // What it has already is never lowered, and asking for it again signs nothing.
  const head = owner.session.state.namespaceRevisions['colophon.authority'];
  await flow.access.change(review, { reads: ['tasks'] });
  expect(flow.state.notice).toBeUndefined();
  expect(owner.session.state.namespaceRevisions['colophon.authority']).toBe(head!);

  await flow.access.change(review, { reads: ['notes'] });
  expect(row()).toMatchObject({ reads: ['notes', 'tasks'], changes: ['tasks'] });
  // The review is spent: the grant isn't the one that was shown any more.
  await flow.access.change(review, { changes: ['notes'] });
  expect(flow.state.notice).toEqual({ kind: 'couldNotFinish', cause: 'changedMeanwhile' });
  expect(row().changes).toEqual(['tasks']);
  await flow.access.change((await flow.access.review(row()))!, { changes: ['notes'] });
  expect(row().changes).toEqual(['notes', 'tasks']);

  await tablet.session.syncNow(); await tablet.session.refresh();
  expect(await admitted(tablet.session, 'notes')).toBe(1);
  // It writes there from its next start, as an app that opens that part.
  const again = await Device.make({ now: clock, homes, label: 'Tablet', memberKind: glue.AccountMemberKind.Device, namespaces: ['notes', 'tasks'], member: tablet.member, medium: tablet.medium });
  await again.session.restore(); again.session.stopSync();
  await note(again.session, 'after');
  await again.session.syncNow();
  await settle(owner);
  expect(await admitted(owner.session, 'notes')).toBe(2);

  await flow.devices.remove(row());
  await note(owner.session, 'later');
  await settle(owner);
  await again.session.syncNow(); await again.session.refresh();
  // What is written after that never reaches it.
  expect(await admitted(owner.session, 'notes')).toBe(3);
  expect(await admitted(again.session, 'notes')).toBe(2);
  owner.close(); tablet.close(); again.close();
}, 120_000);

test('an agent gets only the operations agents may have, one kind of change at a time, and a limit is never dropped', async () => {
  const { owner, clock, join, flowOf } = await flowLibrary(host, ['notes', 'reading.saved']);
  const flow = await flowOf(owner), end = clock() + DAY;
  const helper = await join('Helper', { memberKind: Agent, terms: { expires: date(end) } });
  const row = (name: string) => flow.access.rows.find(r => r.name === name)!;
  const review = (await flow.access.review(row('Helper')))!;
  const allowed = review.agentOptions.find(o => o.namespace === 'reading.saved' && o.access === 'Write')!.kinds;
  expect(allowed!.length).toBeGreaterThan(0);
  await flow.access.change(review, { changes: ['reading.saved'], ends: end + DAY });
  expect(row('Helper')).toMatchObject({ changes: ['notes'], endsMs: end });
  await flow.access.change(review, { changes: ['reading.saved'] });
  expect(flow.state.notice).toBeUndefined();
  expect((await flow.access.review(row('Helper')))!.records.find(r => r.namespace === 'reading.saved')).toEqual({ namespace: 'reading.saved', access: 'Write', kinds: allowed! });

  const limited = await join('Player', { terms: { records: [{ namespace: 'notes', access: 'propose', kinds: ['note'] }] }, memberKind: App });
  await flow.access.change((await flow.access.review(row('Player')))!, { changes: ['notes'] });
  expect(flow.state.notice).toEqual({ kind: 'accessHasLimits', name: 'Player' });
  expect(row('Player')).toMatchObject({ changes: [], suggests: ['notes'] });
  owner.close(); helper.close(); limited.close();
}, 120_000);
