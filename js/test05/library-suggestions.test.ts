// What apps and agents suggest, as a browser with a key of the library shows and answers it, over the real relay: whole
// changes, an answer only for what was shown, and what became of it when another device answered too.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { bookDetail, defaultApp, glue, init, libraryApp, libraryAppCommand, libraryDefaultCommand, LibraryCatalog, LibraryFlow, type DomainCommand, type HomeTransport, HomeTransportError, type LibraryApp, type MemoryMedium } from '../src/session/index.js';
import { authorityOnly } from './journey.ts';
import { BunRelayHost } from './relay-bun.ts';
import { approveByCode, Device, note, RelayHome } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });
const BOOKS = 'reading.books', namespaces = ['library', 'notes', BOOKS];
const book = (kind: string, input: object): DomainCommand => ({ namespace: BOOKS, kind, payloadJson: JSON.stringify(input) });
const write = (device: Device, command: DomainCommand) => device.session.perform(command, device.session.observedRevision);
const suggest = (device: Device, command: DomainCommand) => device.session.propose(command, device.session.observedRevision);

/** A library with a home, the owner's browser, and a helper that may only suggest. */
async function library(ownerOpens: { namespaces: string[]; libraryNamespaces?: string[] } = { namespaces }) {
  let now = Date.parse('2026-12-01T09:00:00Z'), online = true;
  const clock = (): number => now;
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/answers-${crypto.randomUUID().slice(0, 8)}`, clock);
  const transport: HomeTransport = { send: async (request, signal) => {
    if (!online) throw new HomeTransportError('offline', 'no network');
    const answer = await relay.transport().send(request, signal);
    if (request.method !== 'GET') { now += 1000; await relay.tick(); }
    return answer;
  } };
  const devices: Device[] = [], home = { endpoint: `${relay.base}/`, transport };
  const settle = async (...some: Device[]): Promise<void> => {
    for (const device of some) for (let n = 0; ; n++) {
      now += 1000;
      const ok = await device.session.syncNow();
      await relay.tick();
      if (ok && device.session.phase.kind === 'ready' && device.session.homeIssues.length === 0 && device.session.homeFaults.length === 0) break;
      if (n === 8) throw new Error(`did not settle: ${device.describe()}`);
    }
  };
  const owner = await Device.make({ now: clock, ...ownerOpens, homes: [{ ...home, request: async (account: string) => { await relay.start(account, []); return relay.memberRequest(account); } }] });
  devices.push(owner);
  await owner.session.create();
  owner.session.stopSync();
  await owner.session.ensureCatalog();
  await settle(owner);
  const join = async (terms?: object, more: Parameters<typeof Device.make>[0] = {}): Promise<Device> => {
    const device = await Device.make({ now: clock, medium: authorityOnly(owner.medium as MemoryMedium), namespaces, homes: [home], ...more });
    devices.push(device);
    await device.session.restore();
    device.session.stopSync();
    await approveByCode(device.session, owner.session, terms && JSON.stringify(terms));
    await settle(owner, device, device);
    return device;
  };
  const helper = await join({ records: namespaces.map(namespace => ({ access: 'propose', namespace })) }, { memberKind: glue.AccountMemberKind.Agent });
  const flow = new LibraryFlow(owner.session, { appName: 'Shelf' });
  return { owner, helper, flow, settle, join, offline: () => { online = false; }, close: async () => { await flow.close(); for (const d of devices) d.close(); } };
}

test('an app that offers itself as the default is one choice, and only the app that was shown is accepted', async () => {
  const { owner, helper, flow, settle, close } = await library();
  try {
    const app: LibraryApp = { id: helper.session.memberId!, name: 'Bluebird', publisher: 'Example', link: 'bluebird://record/{namespace}/{kind}/{id}' };
    await suggest(helper, libraryAppCommand(app));
    await suggest(helper, libraryDefaultCommand(BOOKS, app.id));
    await settle(helper, owner);
    const { rows, complete } = await flow.suggestions.read();
    expect(complete).toBe(true);
    expect(rows.map(r => flow.words.suggestion(r))).toEqual([{ title: 'Add this app and open books with Bluebird by Example', from: 'From Test device, in app settings' }]);

    // The app's own suggestion is answered elsewhere and made again: that is not what the person saw.
    const [registration] = (await owner.session.suggestions('library')).filter(s => s.kind === 'app');
    await owner.session.resolve([registration!], false, owner.session.observedRevision);
    await settle(owner, helper);
    await suggest(helper, libraryAppCommand(app));
    await settle(helper, owner);
    await flow.suggestions.accept(rows[0]!);
    expect(flow.state.notice).toEqual({ kind: 'couldNotFinish', cause: 'changedMeanwhile' });
    expect(await defaultApp(owner.session, BOOKS)).toBeUndefined();
    const [again] = (await flow.suggestions.read()).rows;
    await flow.suggestions.accept(again!);
    expect(flow.state.notice).toBeUndefined();
    expect(await defaultApp(owner.session, BOOKS)).toEqual(app);
    expect((await flow.suggestions.read()).rows).toEqual([]);

    // A new way to open items is said, and the link itself never shown. Another app's name can't be suggested.
    await settle(owner, helper);
    await suggest(helper, libraryAppCommand({ ...app, link: 'other://record/{namespace}/{kind}/{id}' }));
    await suggest(helper, libraryAppCommand({ ...app, id: 'someone-else' }));
    await settle(helper, owner);
    const [changed, foreign] = (await flow.suggestions.read()).rows;
    expect(changed!.line).toBe('Bluebird by Example changed how it opens items');
    expect(flow.words.suggestion(foreign!)).toMatchObject({ title: 'The suggested app is unavailable.', note: 'You can decline this suggestion. It can’t be accepted here.' });
    await flow.suggestions.accept(foreign!);
    expect(flow.state.notice?.kind).toBe('couldNotFinish');
    for (const row of [changed!, foreign!]) { await flow.suggestions.decline(row); expect(flow.state.notice).toBeUndefined(); }
    expect(await libraryApp(owner.session, app.id)).toEqual(app);
    expect(await libraryApp(owner.session, 'someone-else')).toBeUndefined();
  } finally { await close(); }
}, 120_000);

test('a change to a book is shown whole beside the book as it is, and read again before it is accepted', async () => {
  const { owner, helper, flow, settle, close } = await library();
  try {
    await write(owner, book('addBook', { id: 'b', title: 'Old title', creator: 'A. Reader' }));
    await write(owner, book('addNote', { id: 'n', book: 'b', text: 'First note' }));
    await settle(owner, helper);
    await suggest(helper, book('addBook', { id: 'new', title: 'Dune', creator: 'Frank Herbert' }));
    await suggest(helper, book('editBook', { id: 'b', isbn: 'Remove' }));
    await suggest(helper, book('editBook', { id: 'b', isbn: null }));
    await suggest(helper, book('editNote', { id: 'n', text: 'Better\nISBN — Remove' }));
    await suggest(helper, book('setPlan', { id: 'b', status: 'finished' }));
    await suggest(helper, book('editBook', { id: 'b', title: 'x'.repeat(1300) }));
    await suggest(helper, book('colophon.suggest', { from: { pairing: 'ab'.repeat(16), name: 'Chat' }, children: [{ kind: 'addNote', payload: { id: 'asked', book: 'b', text: 'Ask June' } }] }));
    await suggest(helper, book('colophon.suggest', { children: ['two', 'three'].map(id => ({ kind: 'addBook', payload: { id, title: id, creator: 'C' } })) }));
    await suggest(helper, { namespace: 'notes', kind: 'note.put', payloadJson: JSON.stringify({ id: 'x', text: 'Buy\nmilk\u202e' }) });
    await settle(helper, owner);
    const { rows } = await flow.suggestions.read(), titles = rows.map(r => [flow.words.suggestion(r).title, r.canAccept]);
    const current = '“Old title” by “A. Reader”';
    expect(titles).toEqual([
      ['Buy milk', true],
      ['Add book\nTitle — “Dune”\nAuthor — “Frank Herbert”', true],
      // Text that says Remove is not the same as removing it.
      [`Edit book\n${current}\nISBN — “Remove”`, true], [`Edit book\n${current}\nISBN — Remove`, true],
      [`Edit note\n${current}\nCurrent note — “First note”\nNew text — “Better ISBN — Remove”`, true],
      [`Change reading plan\n${current}\nFinished`, true],
      ['Edit book\nThe full change isn’t available here.', false],
      [`Add note\n${current}\nNew text — “Ask June”`, true],
      ['Several changes at once', false],
    ]);
    expect(rows[7]!.from).toBe('a chat app that calls itself “Chat”, through Test device');

    // The note changed while the person read: the same suggestion is a different change now.
    const edit = rows[4]!;
    await write(owner, book('editNote', { id: 'n', text: 'Changed meanwhile' }));
    await flow.suggestions.accept(edit);
    expect(flow.state.notice).toEqual({ kind: 'couldNotFinish', cause: 'changedMeanwhile' });
    const again = (await flow.suggestions.read()).rows.find(r => r.id === edit.id)!;
    expect(again.line).toContain('Current note — “Changed meanwhile”');
    await flow.suggestions.accept(again);
    expect(flow.state.notice).toBeUndefined();

    // Several at once: what can't be shown whole is not accepted, and each says what became of it.
    const [milk, dune, , , , , long, asked, several] = rows;
    const answers = await flow.suggestions.answer([dune!, milk!, long!, asked!, several!, edit], true);
    expect([dune, milk, long, asked, several, edit].map(r => answers.get(r!.id))).toEqual([{ kind: 'settled' }, { kind: 'settled' }, { kind: 'notAnswered' }, { kind: 'settled' }, { kind: 'notAnswered' }, { kind: 'notAnswered' }]);
    expect(flow.state.notice).toBeUndefined();
    expect((await bookDetail(owner.session, 'new'))?.book.title).toBe('Dune');
    expect(await bookDetail(owner.session, 'two')).toBeUndefined();
    await flow.suggestions.decline(several!);
    expect(flow.state.notice).toBeUndefined();
    expect((await flow.suggestions.read()).rows.map(r => r.id)).toEqual([rows[2]!.id, rows[3]!.id, rows[5]!.id, long!.id]);
  } finally { await close(); }
}, 120_000);

test('text a suggester wrote shows by the core’s rule and whole, and what no row describes can’t be accepted', async () => {
  const { owner, helper, flow, settle, close } = await library({ namespaces: ['notes', BOOKS], libraryNamespaces: namespaces });
  try {
    // The app doesn't list `library`: it opens it, and asked for the right to answer there.
    await owner.session.ensureCatalog(LibraryCatalog.defaultNamespaces.filter(n => n.namespace === 'library'));
    await owner.session.updateKind('library', { name: 'later', version: 1, merge: 'fields', fields: { title: { type: 'string', max: 200 } }, required: ['title'], maxBytes: 4096 });
    await settle(owner, helper);
    const long = 'One long line of more than sixty characters, which is not cut, with “quotes” in it.';
    await suggest(helper, book('addBook', { id: 'long', title: long, creator: 'C' }));
    await suggest(helper, book('addBook', { id: 'turned', title: 'Dune\u202e trebreH', creator: 'C' }));
    await suggest(helper, { namespace: 'library', kind: 'later', payloadJson: JSON.stringify({ id: 'x', title: 'Looks fine' }) });
    await suggest(helper, libraryAppCommand({ id: helper.session.memberId!, name: 'Blue\u202ebird', publisher: 'Ex\nample', link: 'bluebird://record/{id}' }));
    await settle(helper, owner);
    const { rows } = await flow.suggestions.read();
    expect(rows.map(r => [r.line, r.canAccept])).toEqual([
      [`Add book\nTitle — “${long.replace(/[“”]/gu, '"')}”\nAuthor — “C”`, true],
      ['Add book\nThe full change isn’t available here.', false],
      ['Looks fine', false],
      ['Use Blue bird by Ex ample to open items', true],
    ]);
    await flow.suggestions.accept(rows[2]!);
    expect(flow.state.notice?.kind).toBe('couldNotFinish');
    await flow.suggestions.accept(rows[3]!);
    expect(flow.state.notice).toBeUndefined();
    await flow.suggestions.decline(rows[2]!);
    expect((await flow.suggestions.read()).rows.map(r => r.id)).toEqual([rows[0]!.id, rows[1]!.id]);
  } finally { await close(); }
}, 120_000);

test('an answer says what became of it: another device answered first, a pair was split, or the home is away', async () => {
  const { owner, helper, flow, settle, join, offline, close } = await library();
  try {
    // Marked as the owner's before the two write apart from each other.
    const mark = (id: string) => write(owner, libraryAppCommand({ id, name: id, publisher: 'P', link: `${id}://record/{id}` }));
    await mark('first');
    const other = await join(undefined, { owner: owner.owner });
    const app = helper.session.memberId!;
    for (const id of ['one', 'two', 'three', 'four']) await suggest(helper, { namespace: 'notes', kind: 'note.put', payloadJson: JSON.stringify({ id, text: id }) });
    await suggest(helper, libraryAppCommand({ id: app, name: 'Bluebird', publisher: 'Example', link: 'bluebird://record/{id}' }));
    await suggest(helper, libraryDefaultCommand('notes', app));
    await settle(helper, owner, other);
    const { rows } = await flow.suggestions.read(), row = (line: string) => rows.find(r => r.line === line)!;
    const pair = rows.find(r => r.registrationId !== undefined)!;
    expect(rows.length).toBe(5);

    // The other device declines, and this one doesn't know: its own record clock is ahead, so the first answer stands.
    const declineElsewhere = async (namespace: string, id: string): Promise<void> => {
      await other.session.resolve((await other.session.suggestions(namespace)).filter(s => s.id === id), false, other.session.observedRevision);
      await settle(other);
    };
    await declineElsewhere('notes', row('one').id);
    await declineElsewhere('library', pair.registrationId!);
    for (const id of ['a', 'b', 'c']) {
      await note(owner.session, id);
      await mark(id);
    }
    const answers = await flow.suggestions.answer([row('one'), row('three'), pair], true);
    expect(Object.fromEntries(answers)).toEqual({ [row('one').id]: { kind: 'differs', accepted: false }, [row('three').id]: { kind: 'settled' }, [pair.id]: { kind: 'split', detailsAccepted: false } });
    expect(flow.words.suggestionAnswer(answers.get(pair.id)!)).toBe('The proposed change of default app was accepted. The app’s details were declined.');
    expect(flow.state.notice).toBeUndefined();

    await settle(other);
    await declineElsewhere('notes', row('two').id);
    for (const id of ['d', 'e']) await note(owner.session, id);
    await flow.suggestions.accept(row('two'));
    expect(flow.state.notice).toEqual({ kind: 'suggestionChanged', accepted: false });
    expect(flow.words.notice(flow.state.notice!)).toBe('A suggestion you accepted now shows as declined.');

    offline();
    await flow.suggestions.decline(row('four'));
    expect(flow.state.notice).toEqual({ kind: 'suggestionUnconfirmed' });
    const away = await flow.suggestions.read();
    expect([away.complete, away.mayBeOutOfDate, away.rows.some(r => r.id === row('four').id)]).toEqual([true, true, false]);
    owner.session.lock();
    expect(await flow.suggestions.read()).toMatchObject({ rows: [], complete: false });
  } finally { await close(); }
}, 120_000);
