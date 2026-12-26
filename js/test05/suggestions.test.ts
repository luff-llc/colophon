// What only the owner may write: an app suggests it and the owner accepts, an owner's device is marked again once the key
// that marked it is gone, and a library that keeps the older shared kinds goes on as it was.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { glue, init, keyIdOf, libraryApp, libraryAppCommand, LeavesBehindError, LibraryCatalog, type MemoryMedium, type LibraryApp, WebCryptoKeyProvider } from '../src/session/index.js';
import { authorityOnly } from './journey.ts';
import { BunRelayHost } from './relay-bun.ts';
import { approveByCode, Device, RelayHome } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });

const app: LibraryApp = { id: 'reader', name: 'Reader', publisher: 'P', link: 'reader://record/{namespace}/{kind}/{id}' };
const put = (device: Device, more: Partial<LibraryApp> = {}) =>
  device.session.perform(libraryAppCommand({ ...app, ...more }), device.session.observedRevision);

test('an app suggests its own record, and the owner’s device accepts it', async () => {
  let now = Date.parse('2026-11-20T09:00:00Z');
  const clock = (): number => now;
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/suggest-${crypto.randomUUID().slice(0, 8)}`, clock);
  const settle = async (...devices: Device[]): Promise<void> => {
    for (const device of devices) for (let n = 0; ; n++) {
      now += 1000;
      const ok = await device.session.syncNow();
      await relay.tick();
      if (ok && device.session.phase.kind === 'ready' && device.session.homeIssues.length === 0 && device.session.homeFaults.length === 0) break;
      if (n === 8) throw new Error(`did not settle: ${device.describe()}`);
    }
  };
  const home = { endpoint: `${relay.base}/`, transport: relay.transport() };
  // A device, which its home tells who follows the library: an app is not told, so its yes would name the guest.
  const owner = await Device.make({ now: clock, memberKind: glue.AccountMemberKind.Device, namespaces: ['library', 'notes'],
    homes: [{ ...home, request: async (account: string) => { await relay.start(account, []); return relay.memberRequest(account); } }] });
  let guest: Device | undefined;
  try {
    await owner.session.create();
    owner.session.stopSync();
    await owner.session.ensureCatalog();
    await settle(owner);
    guest = await Device.make({ now: clock, medium: authorityOnly(owner.medium as MemoryMedium), namespaces: ['library', 'notes'], homes: [home] });
    await guest.session.restore();
    guest.session.stopSync();
    await approveByCode(guest.session, owner.session, '{"records":[{"access":"write","namespace":"library"}]}');
    await settle(owner, guest, guest);

    await expect(put(guest)).rejects.toThrow();
    await guest.session.refresh();
    for (const id of ['reader', 'unwanted']) await guest.session.propose(libraryAppCommand({ ...app, id }), guest.session.observedRevision);
    expect(await libraryApp(guest.session, 'reader')).toBeUndefined();
    await expect(guest.session.resolve(await guest.session.suggestions('library'), true, guest.session.observedRevision)).rejects.toThrow();
    await guest.session.refresh();
    await settle(guest, owner, owner);

    const found = await owner.session.suggestions('library');
    expect(found.map(s => [s.kind, s.proposer, (JSON.parse(s.payloadJson) as LibraryApp).id])).toEqual([['app', guest.session.memberId!, 'reader'], ['app', guest.session.memberId!, 'unwanted']]);
    // The no comes first, from a device that has written nothing here yet: it counts like the yes.
    await owner.session.resolve(found.slice(1), false, owner.session.observedRevision);
    expect((await owner.session.suggestions('library')).map(s => s.id)).toEqual([found[0]!.id]);
    await owner.session.resolve(found.slice(0, 1), true, owner.session.observedRevision);
    expect(await owner.session.suggestions('library')).toEqual([]);
    expect(await libraryApp(owner.session, 'reader')).toEqual(app);
    expect(await libraryApp(owner.session, 'unwanted')).toBeUndefined();
    await settle(owner, guest, guest);
    expect(await libraryApp(guest.session, 'reader')).toEqual(app);
    expect(await guest.session.suggestions('library')).toEqual([]);
  } finally { owner.close(); guest?.close(); }
}, 120_000);

test('a page that is not told who follows the library goes ahead once its person says so', async () => {
  let now = Date.parse('2026-11-20T09:00:00Z');
  const clock = (): number => now;
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/page-${crypto.randomUUID().slice(0, 8)}`, clock);
  const settle = async (device: Device): Promise<void> => { for (let n = 0; n < 3; n++) { now += 1000; await device.session.syncNow(); await relay.tick(); } };
  const home = { endpoint: `${relay.base}/`, transport: relay.transport() };
  const owner = await Device.make({ now: clock, namespaces: ['library', 'notes'],
    homes: [{ ...home, request: async (account: string) => { await relay.start(account, []); return relay.memberRequest(account); } }] });
  const primary = Object.getOwnPropertyDescriptor(glue.Home.prototype, 'primary')!;
  let guest: Device | undefined;
  try {
    await owner.session.create();
    owner.session.stopSync();
    await owner.session.ensureCatalog();
    await settle(owner);
    guest = await Device.make({ now: clock, medium: authorityOnly(owner.medium as MemoryMedium), namespaces: ['library', 'notes'], homes: [home] });
    await guest.session.restore();
    guest.session.stopSync();
    await approveByCode(guest.session, owner.session, '{"records":[{"access":"write","namespace":"library"}]}');
    await settle(owner); await settle(guest); await settle(owner);

    // Every version reads a mark that names the library's main home. Without one it asks for a newer version.
    Object.defineProperty(glue.Home.prototype, 'primary', { ...primary, get: () => false });
    const refused = await put(owner).then(() => undefined, (e: unknown) => e);
    expect(refused).toBeInstanceOf(LeavesBehindError);
    const { who } = refused as LeavesBehindError;
    expect(who.map(w => w.id)).toEqual([guest.session.memberId!]);
    expect(await libraryApp(owner.session, 'reader')).toBeUndefined();
    await owner.session.perform(libraryAppCommand(app), owner.session.observedRevision, { leaveBehind: who });
    expect(await libraryApp(owner.session, 'reader')).toEqual(app);
  } finally { Object.defineProperty(glue.Home.prototype, 'primary', primary); owner.close(); guest?.close(); }
}, 120_000);

test('an owner’s device is marked again by the key that takes the first one’s place', async () => {
  const first = await Device.make({ namespaces: ['library', 'notes'] });
  await first.session.create();
  await first.session.ensureCatalog();
  await put(first);
  const second = await WebCryptoKeyProvider.generate();
  await first.session.addController(second, 'Second', [glue.ControllerRole.Approve, glue.ControllerRole.Control]);
  await first.session.flushCheckpoint();
  first.close();
  const again = await Device.make({ medium: first.medium, member: first.member, owner: second, namespaces: ['library', 'notes'] });
  try {
    await again.session.restore();
    const entries = (): number => (first.medium as MemoryMedium).listing().filter(e => e.path.startsWith('authority/')).length;
    const before = entries();
    await put(again, { name: 'Same mark' });
    expect(entries()).toBe(before);
    await again.session.performAct('key.remove', { key: await keyIdOf(first.owner) });
    const removed = entries();
    await put(again, { name: 'Marked again' });
    expect(entries()).toBe(removed + 1);
    await put(again, { name: 'Once' });
    expect(entries()).toBe(removed + 1);
    expect((await libraryApp(again.session, 'reader'))?.name).toBe('Once');
  } finally { again.close(); }
}, 120_000);

test('a library that keeps the older shared kinds goes on with them: they can’t be narrowed in place', async () => {
  const made = await Device.make({ namespaces: ['notes'] });
  await made.session.create();
  const current = LibraryCatalog.namespaces.find(n => n.namespace === 'library')!.kinds as { version: number; rules?: unknown }[];
  const older = current.map(({ rules: _, ...kind }) => ({ ...kind, version: 1 }));
  expect((await made.session.declaredNamespaces()).map(n => n.namespace)).toEqual(['notes']);
  await made.session.addNamespaces([{ namespace: 'library', kinds: older }]);
  await made.session.flushCheckpoint();
  made.close();
  const device = await Device.make({ medium: made.medium, member: made.member, owner: made.owner, namespaces: ['notes', 'library'] });
  try {
    await device.session.restore();
    await device.session.ensureCatalog();
    const kept = async () => (await device.session.declaredNamespaces()).find(n => n.namespace === 'library')!.kinds;
    expect(await kept()).toEqual(older);
    await expect(device.session.updateKind('library', current[0])).rejects.toThrow(/only additive changes/);
    await device.session.refresh();
    await put(device);
    expect(await libraryApp(device.session, 'reader')).toEqual(app);
    expect(await kept()).toEqual(older);
  } finally { device.close(); }
}, 120_000);
