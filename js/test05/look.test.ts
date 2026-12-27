// `look`: one read of a part of the library an app doesn't open, in a session and storage of its own, through the real
// relay. It never widens access, keeps nothing of the part in the app's own records, and closes behind itself.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import {
  init, LibraryCatalog, LibraryLooks, MemoryMedium, MemoryPrivateStore, type ColophonSession, type HomeTransport, type LookPlaces,
} from '../src/session/index.js';
import { authorityOnly, settle, untilApproved } from './journey.ts';
import { BunRelayHost } from './relay-bun.ts';
import { approveByScan, assert, Device, equal, note, RelayHome } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });

/** Side storage in memory: what was opened, how many are open at once, and what is left. */
class Places implements LookPlaces {
  readonly kept = new Map<string, { medium: MemoryMedium; privateStore: MemoryPrivateStore }>();
  opened = 0; now = 0; most = 0;
  async open(namespace: string) {
    const place = this.kept.get(namespace) ?? { medium: new MemoryMedium(), privateStore: new MemoryPrivateStore() };
    this.kept.set(namespace, place);
    this.opened++; this.now++; this.most = Math.max(this.most, this.now);
    return { ...place, close: () => { this.now--; } };
  }
  async remove(namespace: string) { this.kept.delete(namespace); }
}
/** The journal is a part only a journal app declares. */
const journal = () => LibraryCatalog.namespaces.filter(n => n.namespace === 'journal');
const names = async (session: ColophonSession): Promise<string[]> =>
  (JSON.parse(await session.query('journal', 'list', '{"kind":"journal"}')) as { items: { value: { name: string } }[] }).items.map(i => i.value.name);

test('one read beside the open library, only once the person let this browser', async () => {
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/look-${crypto.randomUUID().slice(0, 8)}`);
  const writer = await Device.make({ namespaces: ['journal', 'notes'],
    homes: [{ endpoint: `${relay.base}/`, transport: relay.transport(), request: async account => { await relay.start(account, []); return relay.memberRequest(account); } }] });
  let online = true;
  const wire = relay.transport();
  const transport: HomeTransport = { send: (request, signal) => online ? wire.send(request, signal) : Promise.reject(new TypeError('offline')) };
  let clock = 0;
  let reader: Device | undefined;
  try {
    await writer.session.create();
    await writer.session.ensureCatalog(journal());
    writer.session.stopSync();
    equal(writer.session.phase.kind, 'ready', writer.describe());
    await writer.session.perform({ namespace: 'journal', kind: 'journal', payloadJson: '{"id":"j1","name":"Mornings"}' }, writer.session.observedRevision);
    assert(await settle(writer), () => writer.describe());
    const device = reader = await Device.make({ medium: authorityOnly(writer.medium as MemoryMedium), homes: [{ endpoint: `${relay.base}/`, transport }], now: () => Date.now() + clock });
    await device.session.restore();
    device.session.stopSync();
    await approveByScan(device.session, writer.session);
    assert(await settle(writer), () => writer.describe());
    await untilApproved(device);
    await note(device.session, 'mine');

    const places = new Places();
    const looks = new LibraryLooks(device.session, places);
    // Not let in: said as it is, with nothing opened or changed. A part no library has is not a question of access.
    let ran = false;
    expect(await looks.look('journal', () => { ran = true; })).toEqual({ outcome: 'needsAccess' });
    expect(await looks.look('games.chess', () => { ran = true; })).toEqual({ outcome: 'unavailable' });
    expect([ran, places.opened]).toEqual([false, 0]);
    // The app's own part is read where it is open.
    expect(await looks.look('notes', session => session === device.session)).toEqual({ outcome: 'looked', value: true });

    await writer.session.performAct('member.access', { member: device.session.memberId, records: [{ access: 'read', namespace: 'journal' }] });
    assert(await settle(writer) && await settle(device), () => device.describe());

    // Two at once take turns; both read, and neither may write.
    const seen: ColophonSession[] = [];
    const both = await Promise.all([1, 2].map(() => looks.look('journal', async session => { seen.push(session); return names(session); })));
    expect(both).toEqual([{ outcome: 'looked', value: ['Mornings'] }, { outcome: 'looked', value: ['Mornings'] }]);
    expect([places.most, places.now]).toEqual([1, 0]);
    expect(seen[0]).not.toBe(device.session);
    expect(seen.every(session => !session.hasUsableContent)).toBe(true);
    const write = await looks.look('journal', session => session.perform({ namespace: 'journal', kind: 'journal', payloadJson: '{"id":"j2","name":"No"}' }, session.observedRevision));
    expect(write.outcome).toBe('failed');
    // Nothing of the part is among the app's own records, and the open library goes on as it was.
    expect((device.medium as MemoryMedium).listing().some(e => e.path.startsWith('ops/') && e.path.includes('/journal/'))).toBe(false);
    equal(device.session.phase.kind, 'ready', device.describe());
    await note(device.session, 'still open');

    // Without the home, an earlier look answers; storage that never had the part says so rather than "nothing there".
    online = false;
    clock = 600_000;
    expect(await looks.look('journal', names)).toEqual({ outcome: 'looked', value: ['Mornings'] });
    expect(await new LibraryLooks(device.session, new Places()).look('journal', names)).toEqual({ outcome: 'failed' });
  } finally { reader?.close(); writer.close(); }
}, 180_000);

test('a look after the access ended keeps nothing of the part', async () => {
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/look-${crypto.randomUUID().slice(0, 8)}`);
  const writer = await Device.make({ namespaces: ['journal', 'notes'],
    homes: [{ endpoint: `${relay.base}/`, transport: relay.transport(), request: async account => { await relay.start(account, []); return relay.memberRequest(account); } }] });
  let reader: Device | undefined;
  try {
    await writer.session.create();
    await writer.session.ensureCatalog(journal());
    writer.session.stopSync();
    equal(writer.session.phase.kind, 'ready', writer.describe());
    await writer.session.perform({ namespace: 'journal', kind: 'journal', payloadJson: '{"id":"j1","name":"Mornings"}' }, writer.session.observedRevision);
    assert(await settle(writer), () => writer.describe());
    const device = reader = await Device.make({ medium: authorityOnly(writer.medium as MemoryMedium), homes: [{ endpoint: `${relay.base}/`, transport: relay.transport() }] });
    await device.session.restore();
    device.session.stopSync();
    await approveByScan(device.session, writer.session);
    assert(await settle(writer), () => writer.describe());
    await untilApproved(device);
    await note(device.session, 'mine');

    const places = new Places();
    const looks = new LibraryLooks(device.session, places);
    await writer.session.performAct('member.access', { member: device.session.memberId, records: [{ access: 'read', namespace: 'journal' }] });
    assert(await settle(writer) && await settle(device), () => device.describe());

    expect(await looks.look('journal', names)).toEqual({ outcome: 'looked', value: ['Mornings'] });
    await writer.session.performAct('member.limit', { member: device.session.memberId, scope: { notes: 'write' } });
    assert(await settle(writer) && await settle(device), () => device.describe());
    expect(await looks.look('journal', names)).toEqual({ outcome: 'needsAccess' });
    expect(places.kept.size).toBe(0);
  } finally { reader?.close(); writer.close(); }
}, 180_000);

test('a library without a home has nothing of another part here', async () => {
  const device = await Device.make({ namespaces: ['notes'], libraryNamespaces: ['journal', 'notes'] });
  try {
    await device.session.create();
    await device.session.ensureCatalog(journal());
    equal(device.session.phase.kind, 'ready', device.describe());
    const places = new Places();
    expect(await new LibraryLooks(device.session, places).look('journal', names)).toEqual({ outcome: 'unavailable' });
    expect(places.opened).toBe(0);
    expect((await device.session.declaredNamespaces()).some(d => d.namespace === 'journal' && d.kinds.length > 0)).toBe(true);
  } finally { device.close(); }
}, 60_000);
