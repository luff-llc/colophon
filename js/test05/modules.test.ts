// A module put in, upgraded and taken out from the session (`session.modules`), against the reference relay.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { glue, init, keyIdOf, LibraryCatalog, type MemoryMedium } from '../src/session/index.js';
import { recordNow } from '../src/session/records-read.js';
import { authorityOnly } from './journey.ts';
import { BunRelayHost, repository } from './relay-bun.ts';
import { approveByCode, Device, note, RelayHome } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });

const asAnswer = (name: string, about: string, part: string): object => ({ format: 'colophon/translation/1', engine: 'fields/1', name, about,
  from: { namespace: part, kind: 'ask' }, to: { namespace: part, kind: 'answer' }, fields: { text: { from: 'title' } } });
/** A module that keeps asks and answers and says how one reads as the other, by each of these translations. */
const tidier = (translations: Record<string, string>): object => ({ format: 'colophon/module/1', name: 'tidy', about: 'Tidies.',
  kinds: { '@.tidy': [['answer', 'text'], ['ask', 'title']].map(([name, field]) => ({ name, version: 2, merge: 'fields', required: [], maxBytes: 1024,
    fields: { [field!]: { type: 'string', max: 100 } } })) },
  translations: Object.fromEntries(Object.entries(translations).map(([name, about]) => [name, asAnswer(name, about, '@.tidy')])), asks: [] });

test('a module’s translations go into the library with it, and only what it brought comes out', async () => {
  const device = await Device.make({ namespaces: ['notes', 'library.translations'] });
  try {
    await device.session.create();
    const modules = device.session.modules, into = { into: 'notes' };
    type Kept = { document: { about: string; from: { namespace: string } }; module: string; brought: string; removed?: boolean };
    const kept = async (id: string): Promise<Kept | undefined> => {
      await device.session.restore();
      return recordNow<Kept>(device.session, 'library.translations', 'translation', id);
    };
    const first = tidier({ a: 'First.', b: 'Second.' }), next = tidier({ b: 'Second, better.' });
    expect((await modules.previewInstall(first, into)).translations)
      .toEqual(['a@notes', 'b@notes'].map(name => ({ name, removed: false, from: 'notes.tidy/ask', to: 'notes.tidy/answer' })));
    const outside = { ...first, translations: { out: { ...asAnswer('out', 'Out.', '@.tidy'), to: { namespace: 'board', kind: 'card' } } } };
    expect((await modules.previewInstall(outside, into)).text).toContain("board/card is not this module's own, and the library does not keep it");
    await expect(modules.install(JSON.stringify(first).replace('1024', '1024.0'), into)).rejects.toThrow();
    await modules.install(JSON.stringify(first), into);
    const a = await kept('a@notes');
    expect([a?.module, a?.document.from.namespace, a?.brought.length]).toEqual(['tidy@notes', 'notes.tidy', 64]);
    expect((await modules.previewInstall(first, into)).translations).toEqual([]);
    await modules.install(first, { into: 'other' });
    await modules.remove('tidy@other');
    await modules.upgrade(next, into);
    expect([(await kept('a@notes'))?.removed, (await kept('b@notes'))?.document.about]).toEqual([true, 'Second, better.']);
    await modules.remove('tidy@notes');
    expect((await kept('b@notes'))?.removed).toBe(true);
  } finally { device.close(); }
}, 120_000);

test('where changes wait, a device that isn’t the owner’s yet adds nothing of a module it could not finish', async () => {
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/tidy-${crypto.randomUUID().slice(0, 8)}`);
  const device = await Device.make({ namespaces: ['notes', 'library.translations'], homes: [{ endpoint: `${relay.base}/`, transport: relay.transport(),
    request: async (account: string) => { await relay.start(account, []); return relay.memberRequest(account); } }] });
  try {
    await device.session.create();
    await device.session.ensureCatalog([LibraryCatalog.translations]);
    await device.session.syncNow();
    device.session.stopSync();
    await device.session.performAct('delay.set', { seconds: 3600, veto: { key: await keyIdOf(device.owner) } });
    await expect(device.session.modules.install(tidier({ a: 'First.' }), { into: 'notes' })).rejects.toThrow('wait to be marked');
    expect((await device.session.declaredNamespaces()).map(n => n.namespace)).not.toContain('notes.tidy');
  } finally { device.close(); }
}, 120_000);

test('an agent does what a module asks for until it is taken out, and its records stay', async () => {
  const scribe = JSON.parse(readFileSync(`${repository}/crates/colophon-law/examples/modules/scribe.json`, 'utf8')) as unknown;
  let now = Date.parse('2026-11-20T09:00:00Z');
  const clock = (): number => now;
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/modules-${crypto.randomUUID().slice(0, 8)}`, clock);
  const settle = async (device: Device): Promise<void> => {
    for (let n = 0; n < 8; n++) {
      now += 1000;
      const ok = await device.session.syncNow();
      await relay.tick();
      if (ok && device.session.phase.kind === 'ready' && device.session.homeIssues.length === 0 && device.session.homeFaults.length === 0) return;
    }
    throw new Error(`did not settle: ${device.describe()}`);
  };
  // A device, which its home tells who follows the library: an app is not told, so its changes would name the agent.
  const owner = await Device.make({ now: clock, memberKind: glue.AccountMemberKind.Device, namespaces: ['notes'], homes: [{ endpoint: `${relay.base}/`, transport: relay.transport(),
    request: async (account: string) => { await relay.start(account, []); return relay.memberRequest(account); } }] });
  let agent: Device | undefined;
  try {
    await owner.session.create();
    owner.session.stopSync();
    await settle(owner);
    agent = await Device.make({ now: clock, medium: authorityOnly(owner.medium as MemoryMedium), namespaces: ['notes', 'notes.tidy'],
      homes: [{ endpoint: `${relay.base}/`, transport: relay.transport() }] });
    const scribeAgent = agent.session;
    await scribeAgent.restore();
    scribeAgent.stopSync();
    await approveByCode(scribeAgent, owner.session, '{"records":[{"access":"write","namespace":"notes"}]}');
    await settle(owner); await settle(agent); await settle(agent);
    await note(scribeAgent, 'a');
    await settle(agent);
    await settle(owner); // It hears from its home which version the agent runs.

    const id = scribeAgent.memberId!;
    const modules = owner.session.modules;
    expect((await modules.read(scribe)).kinds).toEqual({ 'notes.tidy': ['tidied'] });
    const choices = { keys: [id], settings: { hours: { from: '0h', to: '24h' } } };
    const plan = await modules.previewInstall(scribe, choices);
    expect([plan.kinds[0]?.namespace, plan.changesLaw, plan.held]).toEqual(['notes.tidy', true, false]);
    // It no longer suggests changes to notes, which a person agrees to first. Refused or declined, nothing is added.
    expect(plan.endsWriting).toEqual([{ member: id, namespace: 'notes', level: 'propose' }]);
    await expect(modules.install(scribe, choices)).rejects.toThrow('final sync');
    await expect(modules.install(scribe, choices, () => false)).rejects.toThrow('Cancelled');
    expect((await owner.session.declaredNamespaces()).map(n => n.namespace)).not.toContain('notes.tidy');

    // Refused before anything is added: an app that doesn't open the library's translations, and one no reader would take.
    const translating = { ...scribe as object, translations: { 'tidied-as-note': asAnswer('tidied-as-note', 'x', 'notes.tidy') } };
    await expect(modules.install({ ...tidier({ a: 'First.' }), asks: [] }, { into: 'notes' })).rejects.toThrow("doesn't open library.translations");
    await expect(modules.previewInstall(translating, choices)).rejects.toThrow('tidied-as-note');
    expect((await owner.session.declaredNamespaces()).map(n => n.namespace)).not.toContain('notes.tidy');

    await modules.install(scribe, choices, shown => shown.text.includes('scribe'));
    const [installed] = await modules.list();
    expect([installed?.name, installed?.keys[0]?.id]).toEqual(['scribe', id]);
    const tidy = async (record: string): Promise<unknown> => {
      await settle(owner); await settle(agent!); await settle(agent!);
      return scribeAgent.perform({ namespace: 'notes.tidy', kind: 'tidied',
        payloadJson: JSON.stringify({ id: record, note: { namespace: 'notes', kind: 'note.put', id: 'a' } }) }, scribeAgent.observedRevision);
    };
    await tidy('t1');
    await settle(agent);

    await modules.upgrade(scribe, { settings: { hours: { to: '0h' } } });
    await expect(tidy('t2')).rejects.toThrow();

    await settle(owner);
    await modules.remove('scribe');
    expect(await modules.list()).toEqual([]);
    await settle(owner);
    const reader = await Device.make({ now: clock, medium: authorityOnly(owner.medium as MemoryMedium), namespaces: ['notes.tidy'],
      homes: [{ endpoint: `${relay.base}/`, transport: relay.transport() }] });
    try {
      await reader.session.restore();
      reader.session.stopSync();
      await approveByCode(reader.session, owner.session, '{"records":[{"access":"read","namespace":"notes.tidy"}]}');
      await settle(owner); await settle(reader); await settle(reader);
      expect(await reader.session.view('notes.tidy')).toContain('t1');
    } finally { reader.close(); }
  } finally { owner.close(); agent?.close(); }
}, 60_000);
