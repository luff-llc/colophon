// Shared data from a web page: the kinds catalog, connections and the default app; where books are kept and which changed;
// a book looked up in outside catalogues; and an export previewed, then only the kept books added.
import { beforeAll, expect, test } from 'bun:test';
import {
  addImportedBooks, bookDetail, changedBooks, compactBooks, connectionCommand, connections, defaultApp, fillBookCovers, init, isDefault, isRecordRef, libraryAppCommand, LibraryCatalog,
  libraryDefaultCommand, lookupBook, MemoryMedium, marks, openLink, pickEdition, previewBooksImport, recordLink, recordRef, setBookPlace, type ColophonSession, type DomainCommand,
} from '../src/session/index.js';
import { Device, SoftPasskey } from './support.ts';

beforeAll(async () => { await init(); });

const books = (kind: string, input: object): DomainCommand => ({ namespace: 'reading.books', kind, payloadJson: JSON.stringify(input) });
const write = (session: ColophonSession, ...commands: DomainCommand[]) => session.perform(commands, session.observedRevision);
const declared = async (session: ColophonSession) => (await session.declaredNamespaces()).map(n => n.namespace);

test('an older library gets the shared kinds once, then two records are connected and open in the default app', async () => {
  // A library made by an app that knows nothing of the catalog.
  const old = await Device.make({ namespaces: ['reading.books', 'reading.saved'] });
  await old.session.create();
  expect(await declared(old.session)).not.toContain('connections');
  await old.session.flushCheckpoint();
  old.close();
  const again = () => Device.make({ medium: old.medium, member: old.member, owner: old.owner, namespaces: ['connections', 'library', 'reading.books', 'reading.saved'] });
  const app = await again();
  await app.session.restore();
  expect(app.session.phase.kind).toBe('ready');
  expect((await declared(app.session)).sort()).toEqual(['connections', 'library', 'library.devices', 'library.purchases', 'reading.books', 'reading.projects', 'reading.saved']);
  const entries = () => (old.medium as MemoryMedium).listing().filter(e => e.path.startsWith('authority/')).length;
  const once = entries();
  await app.session.ensureCatalog();
  expect(entries()).toBe(once);

  await write(app.session, books('addBook', { id: 'b', title: 'Middlemarch', creator: 'George Eliot' }), books('addNote', { id: 'n1', book: 'b', text: 'web', quote: 'a roar', location: '194' }),
    books('addNote', { id: 'n2', book: 'b', text: 'later' }));
  const first = await marks(app.session, 'reading.books', { limit: 1 });
  expect(first.items.map(m => m.mark)).toEqual(['n2']);
  expect(first.nextOffset).toBe(1);
  const mark = (await marks(app.session, 'reading.books', { offset: 1 })).items[0]!;
  expect(mark).toMatchObject({ quote: 'a roar', note: 'web', place: '194', authorKind: 'person', ref: { namespace: 'reading.books', kind: 'book', id: 'b', anchor: { note: 'n1' } } });
  expect((await marks(app.session, 'reading.saved')).items).toEqual([]);

  const article = recordRef('reading.saved', 'item', 'a/1 {anchor}');
  await write(app.session, connectionCommand({ id: 'c', from: mark.ref, to: article, relation: 'supports', reason: 'same roar' }));
  expect(await connections(app.session, recordRef('reading.books', 'book', 'b'))).toEqual([{ id: 'c', from: mark.ref, to: article, relation: 'supports', reason: 'same roar' }]);
  expect(isRecordRef({ ...article, title: 'copied' })).toBe(false);
  expect(() => connectionCommand({ from: mark.ref, to: { ...article, id: '' } })).toThrow();
  // The library's own check, for an app that skips the helper.
  await expect(write(app.session, { namespace: 'connections', kind: 'connection', payloadJson: JSON.stringify({ id: 'd', from: mark.ref, to: { id: 'x' } }) })).rejects.toThrow();
  await app.session.refresh();

  expect(await defaultApp(app.session, 'reading.saved')).toBeUndefined();
  expect(await isDefault(app.session, 'me', 'reading.saved')).toBe(true);
  const other = { id: 'other', name: 'Other', publisher: 'P', link: 'other://record/{namespace}/{kind}/{id}?anchor={anchor}' };
  await write(app.session, libraryAppCommand(other), libraryDefaultCommand('reading.saved', 'other'), libraryDefaultCommand('reading.books', 'unknown'));
  expect(await defaultApp(app.session, 'reading.saved')).toEqual(other);
  expect(await isDefault(app.session, 'me', 'reading.saved')).toBe(false);
  expect(await openLink(app.session, article)).toBe('other://record/reading.saved/item/a%2F1%20%7Banchor%7D?anchor=');
  expect(recordLink(other.link, mark.ref)).toBe(`other://record/reading.books/book/b?anchor=${btoa('{"note":"n1"}').replace(/=+$/, '')}`);
  for (const scheme of ['javascript', 'intent']) expect(recordLink(`${scheme}://%0aalert(1)//{id}`, article)).toBeUndefined();
  await expect(defaultApp(app.session, 'reading.books')).rejects.toMatchObject({ code: 'notReady' });
  await app.session.flushCheckpoint();
  app.close();
  const third = await again();
  await third.session.restore();
  // One more entry: the first write of an app link marked this device as the owner's.
  expect(entries()).toBe(once + 1);
  expect((await connections(third.session)).length).toBe(1);
  third.close();
}, 120_000);

test('the catalog is declared whole, but a device is given only the parts its app lists', async () => {
  const made = await Device.make({ namespaces: ['connections', 'notes'] });
  await made.session.create();
  const granted = () => [...made.session.members.find(m => m.id === made.session.memberId)!.grant!.namespaces].sort();
  expect(await declared(made.session)).toContain('library.purchases');
  expect(granted()).toEqual(['connections', 'notes']);
  await made.session.ensureCatalog();
  expect(granted()).toEqual(['connections', 'notes']);
  // Named by the app, it is asked for.
  await made.session.ensureCatalog(LibraryCatalog.defaultNamespaces.filter(n => n.namespace === 'library'));
  expect(granted()).toEqual(['connections', 'library', 'notes']);
  made.close();
}, 120_000);

test('a new library declares the catalog with its kinds, and a passkey owner is not asked for it', async () => {
  const made = await Device.make({ namespaces: ['connections', 'notes'] });
  await made.session.create();
  const kinds = (await made.session.declaredNamespaces()).find(n => n.namespace === 'connections')!.kinds;
  expect((kinds).length).toBe(1);
  expect(await connections(made.session)).toEqual([]);
  made.close();
  const passkey = await SoftPasskey.make();
  const person = await Device.make({ owner: passkey, namespaces: ['connections', 'notes'] });
  await person.session.create();
  const asked = passkey.asked;
  await person.session.ensureCatalog();
  expect(passkey.asked).toBe(asked);
  expect(person.session.phase.kind).toBe('ready');
  expect(await declared(person.session)).toEqual(['notes']);
  person.close();
}, 120_000);

test('a place is kept apart from the plan, and one list tells which books changed', async () => {
  const { session } = await Device.make({ namespaces: ['reading.books'] });
  await session.create();
  await write(session, books('addBook', { id: 'a', title: 'A', creator: 'X' }), books('addBook', { id: 'b', title: 'B', creator: 'Y' }),
    books('setPlan', { id: 'a', status: 'reading' }), books('setHolding', { id: 'a', ownership: 'borrowed', format: 'print', via: 'Ann' }));
  const start = await changedBooks(session, {});
  expect(start.changed.map(c => c.row.id).sort()).toEqual(['a', 'b']);
  const receipt = await setBookPlace(session, 'a', 'away');
  const pass = await changedBooks(session, start.seen);
  expect(pass.changed.map(c => [c.row.id, c.parts.includes('holding'), c.parts.includes('plan'), c.row.place, c.row.status])).toEqual([['a', true, false, 'away', 'reading']]);
  const detail = (await bookDetail(session, 'a'))!;
  expect(detail.holding).toMatchObject({ ownership: 'borrowed', format: 'print', via: 'Ann', place: 'away' });
  expect(pass.changed[0]!.row.heads).toEqual(detail.heads);
  expect(receipt).toEqual({ kind: 'saved', operationId: detail.heads.holding! });
  for (const place of ['   ', 'x'.repeat(257)]) { await expect(setBookPlace(session, 'a', place)).rejects.toThrow(); await session.refresh(); }
  expect((await bookDetail(session, 'a'))!.holding!.place).toBe('away');
  await write(session, books('deleteBook', { id: 'b' }));
  expect(await changedBooks(session, pass.seen)).toMatchObject({ changed: [], removed: ['b'] });
  session.shutdown();
}, 120_000);

test('editions are ranked by the core, and an automatic fill writes blanks only', async () => {
  const sent: { url: string; init: RequestInit }[] = [];
  const fetch = async (url: string, init: RequestInit): Promise<Response> => {
    sent.push({ url, init });
    if (url.includes('googleapis')) return Response.json({ items: [{ id: 'g1', volumeInfo: { title: 'To Live', authors: ['Yu Hua'], pageCount: 250, imageLinks: { thumbnail: 'http://books.google.com/i?id=g1&edge=curl' },
      industryIdentifiers: [{ identifier: '9787506365437' }] } }] });
    if (url.includes('Nowhere')) return Response.json({ docs: [{ key: '/works/OL9W', title: 'Else', author_name: ['Nobody'], cover_i: 9 }] });
    return Response.json({ docs: [{ key: '/works/OL2W', title: '活着', author_name: ['余华'], cover_i: 2, isbn: ['9787506365437'], first_publish_year: 1993 },
      { key: '/works/OL3W', title: 'Other', author_name: ['Someone'], cover_i: 3 }] });
  };
  const both = await lookupBook({ title: '活着', creator: '余华 著', isbn: '9787506365437' }, { fetch, googleKey: 'KEY' });
  expect(both.editions[0]).toMatchObject({ confidence: 'sure', ids: { openlibrary: '/works/OL2W', google: 'g1' }, automatic: true });
  expect((both.editions[0]!.covers).length).toBe(2);
  expect(both.editions.at(-1)).toMatchObject({ confidence: 'unsure', automatic: false });
  expect(sent.every(s => s.init.credentials === 'omit' && s.init.referrerPolicy === 'no-referrer')).toBe(true);
  const failed = await lookupBook({ title: 'T', creator: 'C' }, { googleKey: 'KEY', fetch: async url => { if (url.includes('KEY')) throw new Error(url); return new Response('', { status: 503 }); } });
  expect(failed).toEqual({ editions: [], failures: ['openlibrary answered 503', 'google was not reached'] });

  const { session } = await Device.make({ namespaces: ['reading.books'] });
  await session.create();
  await write(session, books('addBook', { id: 'blank', title: '活着', creator: '余华 著', publicationYear: 2012 }), books('addBook', { id: 'none', title: 'Nowhere', creator: 'Q' }),
    books('addBook', { id: 'own', title: 'Nowhere Else', creator: 'Q', coverID: 77 }));
  const dry = await fillBookCovers(session, { fetch, dryRun: true });
  expect(dry.filled.map(f => f.id)).toEqual(['blank']);
  expect((await bookDetail(session, 'blank'))!.book.coverID ?? null).toBe(null);
  const report = await fillBookCovers(session, { fetch, checkFilled: true });
  expect(report.filled.map(f => [f.id, f.set])).toEqual([['blank', { coverID: 2, catalogKey: '/works/OL2W', isbn: '9787506365437' }]]);
  expect(report.needsALook.map(f => f.id)).toEqual(['none']);
  expect(report.doubtful.map(f => f.id)).toEqual(['own']);
  // The year is the person's own, and so is the title when they pick an edition themselves.
  expect((await bookDetail(session, 'blank'))!.book).toMatchObject({ publicationYear: 2012, creator: '余华 著' });
  await pickEdition(session, 'blank', both.editions[0]!, both.editions[0]!.covers.find(c => c.source === 'google')!.url);
  expect((await bookDetail(session, 'blank'))!.book).toMatchObject({ title: '活着', creator: '余华 著', coverID: null, cover: { url: 'https://books.google.com/i?id=g1', source: 'google', id: 'g1' }, publicationYear: 1993, pages: 250 });
  // A book the person changes while the catalogue answers is left for the next pass.
  const during = await fillBookCovers(session, { fetch: async (url, init) => { await write(session, books('editBook', { id: 'none', title: 'Mine' })); return fetch(url, init); } });
  expect(during).toMatchObject({ filled: [], needsALook: [], failures: [{ id: 'none' }] });
  session.shutdown();
}, 120_000);

test('an export is previewed, only the kept books are added, and nothing the person did is undone', async () => {
  const csv = new TextEncoder().encode('index,Title,Author,Format,Status,Ownership,Added date,Started date,Finished date,Archived\n'
    + '1,Middlemarch,George Eliot,Paperback,Read in 2019,Owned,,,,\n2,Der Prozess,Franz Kafka,,At Hand,,,,,\n3,Emma,Jane Austen,,Reading,,,last spring,,\n4,A list,,,Reading Lists,,,,,\n5,Walden,Henry Thoreau,,Wish List,,,,,\n');
  const { session } = await Device.make({ namespaces: ['reading.books'] });
  await session.create();
  await write(session, books('addBook', { id: 'mine', title: 'Middlemarch: A Study', creator: 'Eliot, George' }));
  const preview = await previewBooksImport(session, csv);
  expect(preview.candidates.map(c => [c.id, c.alreadyInLibrary])).toEqual([['booklist:1', true], ['booklist:2', false], ['booklist:3', false], ['booklist:5', false]]);
  expect(preview.candidates[0]!.match).toMatchObject({ inLibrary: 'mine' });
  expect(preview.issues.map(i => i.reason).sort()).toEqual(['readingListNotABook', 'unreadableDateLeftOut']);
  expect((await compactBooks(session)).length).toBe(1);

  const kept = ['booklist:1', 'booklist:2', 'booklist:3'];
  expect(await addImportedBooks(session, csv, kept)).toEqual({ written: 5, added: 2, alreadyInLibrary: 1, removedLeftAlone: 0 });
  const shelf = Object.fromEntries((await compactBooks(session)).map(b => [b.id, [b.status, b.place]]));
  expect(shelf).toEqual({ mine: ['finished', null], 'booklist:2': ['unplanned', 'atHand'], 'booklist:3': ['reading', null] });
  await write(session, books('setPlan', { id: 'booklist:3', status: 'paused' }), books('deleteBook', { id: 'booklist:2' }));
  expect(await addImportedBooks(session, csv, kept)).toEqual({ written: 0, added: 0, alreadyInLibrary: 2, removedLeftAlone: 1 });
  expect((await bookDetail(session, 'booklist:3'))!.currentReading.status).toBe('paused');
  // A run that stopped after a book was added is finished by the next one.
  await write(session, books('addBook', { id: 'booklist:5', title: 'Walden', creator: 'Henry Thoreau' }));
  expect(await addImportedBooks(session, csv, 'all')).toMatchObject({ written: 1, added: 0 });
  expect((await bookDetail(session, 'booklist:5'))!.currentReading.status).toBe('wantToRead');
  // A book the export only matched, removed under the person's own ID, stays removed too.
  await write(session, books('deleteBook', { id: 'mine' }));
  expect(await addImportedBooks(session, csv, 'all')).toMatchObject({ written: 0, added: 0, removedLeftAlone: 2 });
  await expect(previewBooksImport(session, new TextEncoder().encode('hello'))).rejects.toMatchObject({ code: 'import:unreadable' });
  session.shutdown();
}, 120_000);
