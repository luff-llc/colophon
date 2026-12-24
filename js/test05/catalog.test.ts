// The catalog namespaces an app declares by name: the SDK's copy is the file in `kinds/`, a library is given one only when
// an app asks, with its kind documents, and by a key that needs no prompt.
import { beforeAll, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { init, LibraryCatalog, partWords } from '../src/session/index.js';
import { approveByScan, Device, equal } from './support.ts';

beforeAll(async () => { await init(); });

const own = (device: Device) => device.session.members.find(m => m.id === device.session.memberId)?.grant;
const declared = async (device: Device): Promise<string[]> => (await device.session.declaredNamespaces()).map(d => d.namespace);

test('each copy is the file in kinds/', () => {
  for (const { namespace, kindsJSON } of LibraryCatalog.namespaces) {
    const file: unknown = JSON.parse(readFileSync(new URL(`../../kinds/${namespace}.kinds.json`, import.meta.url).pathname, 'utf8'));
    expect(JSON.parse(kindsJSON)).toEqual(file);
  }
  expect(LibraryCatalog.journal.kindsJSON).toBe(LibraryCatalog.journalKinds);
});

test('the parts read as words', () => {
  expect(['journal', 'reading.saved', 'reading.projects', 'games.chess', 'constructor'].map(partWords))
    .toEqual(['journal', 'saved articles', 'reading projects', 'games.chess', 'constructor']);
});

test('a library without the journal gets it only when an app asks, with its kinds, once', async () => {
  const notes = await Device.make();
  // The same device after the app starts keeping a journal: its key and records, now with both parts.
  const device = await Device.make({ medium: notes.medium, member: notes.member, owner: notes.owner, namespaces: ['journal', 'notes'] });
  try {
    await notes.session.create();
    equal(notes.session.phase.kind, 'ready', notes.describe());
    expect(await declared(notes)).not.toContain('journal');
    await notes.session.ensureCatalog([LibraryCatalog.journal]);
    expect((await notes.session.declaredNamespaces()).find(d => d.namespace === 'journal')?.kinds).toEqual(JSON.parse(LibraryCatalog.journalKinds));
    expect(own(notes)?.writable).toContain('journal');
    const revision = notes.session.revision;
    await notes.session.ensureCatalog([LibraryCatalog.journal]);
    expect(notes.session.revision).toBe(revision);
    notes.close();
    await device.session.restore();
    await device.session.perform({ namespace: 'journal', kind: 'journal', payloadJson: '{"id":"j1","name":"Mornings"}' }, device.session.observedRevision);
    expect(JSON.parse(await device.session.query('journal', 'get', '{"kind":"journal","id":"j1"}'))).toMatchObject({ value: { name: 'Mornings' } });
  } finally { device.close(); }
}, 60_000);

test('an app that makes the library with a journal declares it with its kinds, never bare', async () => {
  const device = await Device.make({ namespaces: ['journal'] });
  try {
    await device.session.create();
    equal(device.session.phase.kind, 'ready', device.describe());
    expect(await declared(device)).toEqual(['journal']);
    await device.session.perform({ namespace: 'journal', kind: 'entry', payloadJson: '{"id":"e1","at":"2026-12-20T07:30:00Z","day":"2026-12-20","tags":["walks"]}' }, device.session.observedRevision);
    await expect(device.session.perform({ namespace: 'journal', kind: 'entry', payloadJson: '{"id":"e1","mood":3}' }, device.session.observedRevision)).rejects.toThrow();
  } finally { device.close(); }
}, 60_000);

test('a device without the key of the library changes nothing', async () => {
  const first = await Device.make();
  await first.session.create();
  const second = await Device.make({ medium: first.medium });
  try {
    await second.session.restore();
    await approveByScan(second.session, first.session);
    await second.session.refresh();
    await second.session.ensureCatalog([LibraryCatalog.journal]);
    expect(await declared(second)).not.toContain('journal');
  } finally { second.close(); first.close(); }
}, 60_000);
