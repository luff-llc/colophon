// The devices of a library as a browser with one of its keys lists and removes them, over the real relay.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { glue, init, keyIdOf, WebCryptoKeyProvider } from '../src/session/index.js';
import { addHeldKey, flowLibrary } from './flow-library.ts';
import { BunRelayHost } from './relay-bun.ts';
import { SoftPasskey } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });
const OWNER = [glue.ControllerRole.Approve, glue.ControllerRole.Control];

test('a device is removed with its key of the library, and only as it was shown', async () => {
  const { owner, clock, settle, join, flowOf } = await flowLibrary(host);
  const flow = await flowOf(owner), phoneKey = await WebCryptoKeyProvider.generate(), id = await keyIdOf(phoneKey);
  const phone = await join('Phone', { owner: phoneKey, services: [{ audience: 'https://jobs.example.com', purposes: ['*'] }] });
  await join('Tablet');
  await flow.devices.refresh(); await flow.keys.refreshDates();
  const row = (name: string) => flow.devices.rows.find(d => d.name === name)!;
  expect(flow.devices.rows.map(d => [d.name, d.isThisDevice, d.keyId !== undefined])).toEqual([['Laptop', true, true], ['Phone', false, false], ['Tablet', false, false]]);
  expect(flow.words.deviceLine(row('Phone'), clock())).toBe('Added today · signs for https://jobs.example.com — all purposes');
  expect(flow.words.removeDevice(row('Phone')).message).not.toContain('key');

  // It becomes a key after the row was drawn: the person wasn't told that, so nothing is removed.
  const before = row('Phone');
  await addHeldKey(owner, phone, phoneKey, 'Phone');
  await settle(owner);
  await flow.devices.remove(before);
  expect(flow.state.notice).toEqual({ kind: 'couldNotFinish', cause: 'changedMeanwhile' });
  expect(row('Phone').keyId).toBe(id);
  expect(flow.words.removeDevice(row('Phone')).message).toContain('its key is removed too');

  await flow.devices.remove(row('Phone'));
  expect(flow.state.notice).toBeUndefined();
  expect(flow.devices.rows.map(d => d.name)).toEqual(['Laptop', 'Tablet']);
  expect(owner.session.libraryKeys.map(k => k.id)).toEqual([await keyIdOf(owner.owner)]);
  owner.close(); phone.close();
}, 90_000);

test('a removal that must wait signs nothing, and a key that stays after its device is said', async () => {
  const { owner, clock, settle, slow, join, flowOf, state } = await flowLibrary(host);
  const passkey = await SoftPasskey.make(), flow = await flowOf(owner, [passkey]);
  const phoneKey = await WebCryptoKeyProvider.generate(), phone = await join('Phone', { owner: phoneKey });
  await addHeldKey(owner, phone, phoneKey, 'Phone');
  await owner.session.appointKey(passkey, 'Passkey');
  await settle(owner);
  const row = () => flow.devices.rows.find(d => d.name === 'Phone');
  // A key's removal makes the passkey's lock again, and the person closes its prompt.
  state.refusing = true;
  await flow.devices.remove(row()!);
  expect(row()).toBeUndefined();
  expect(flow.state.notice).toMatchObject({ kind: 'deviceKeyStays', key: { id: await keyIdOf(phoneKey) } });
  expect(flow.words.notice(flow.state.notice!)).toContain('its key “Phone” is still a key of your library');

  const tablet = await join('Tablet');
  await slow();
  await flow.devices.remove(flow.devices.rows.find(d => d.name === 'Tablet')!);
  expect(flow.state.notice).toEqual({ kind: 'changeNeedsProposal', delayMs: 3_600_000 });
  expect(flow.words.notice(flow.state.notice!, clock())).toContain('It could take effect at ');
  expect(owner.session.notices.waiting).toEqual([]);
  expect(flow.devices.rows.map(d => d.name)).toContain('Tablet');
  owner.close(); phone.close(); tablet.close();
}, 90_000);

test("a key that only shares a device's name is never removed with it, and the person is told to look", async () => {
  const { owner, settle, join, flowOf } = await flowLibrary(host);
  const flow = await flowOf(owner), phoneKey = await WebCryptoKeyProvider.generate(), id = await keyIdOf(phoneKey);
  const first = await join('Phone', { owner: phoneKey });
  await owner.session.addController(phoneKey, 'Phone', OWNER);
  await settle(owner);
  const phones = () => flow.devices.rows.filter(d => d.name === 'Phone'), isKey = () => owner.session.libraryKeys.some(k => k.id === id);
  // The only device that ever had the name, and still a name proves nothing.
  expect(phones().map(d => [d.keyId, d.mayHoldKey])).toEqual([[undefined, true]]);
  expect(flow.words.removeDevice(phones()[0]!).message).toContain('It may also hold a key of your library, which stays');
  await flow.devices.remove(phones()[0]!);
  expect(flow.state.notice).toEqual({ kind: 'deviceMayHoldKey', name: 'Phone' });
  expect(flow.words.notice(flow.state.notice!)).toContain('a key called “Phone” stays. Check Keys');
  expect([phones(), isKey()]).toEqual([[], true]);

  const second = await join('Phone');
  expect(phones().map(d => [d.id, d.keyId, d.mayHoldKey])).toEqual([[second.session.memberId, undefined, true]]);
  owner.close(); first.close(); second.close();
}, 90_000);

test('the device that made the library takes its key with it, and an older key that names no device is said to stay', async () => {
  const { owner, settle, join, flowOf } = await flowLibrary(host);
  const phoneKey = await WebCryptoKeyProvider.generate(), phone = await join('Phone', { owner: phoneKey }), made = await keyIdOf(owner.owner);
  await addHeldKey(owner, phone, phoneKey, 'Phone');
  await settle(owner); await settle(phone);
  const flow = await flowOf(phone), laptop = () => flow.devices.rows.find(d => d.name === 'Laptop')!;
  expect([laptop().keyId, laptop().mayHoldKey]).toEqual([made, undefined]);

  // A library made before its first key named the device that holds it.
  const { session } = phone, older = session.libraryKeys.map(k => k.id === made ? { ...k, holder: undefined } : k), now = session.libraryKeys;
  const shows = (libraryKeys: typeof older) => (session as unknown as { set(next: { libraryKeys: typeof older }): void }).set({ libraryKeys });
  shows(older);
  expect(flow.devices.rows.map(d => [d.name, d.keyId !== undefined, d.mayHoldKey])).toEqual([['Laptop', false, true], ['Phone', true, undefined]]);
  expect(flow.words.removeDevice(laptop()).message).toContain('It may also hold a key of your library, which stays');
  // With a newer key of its own beside it: that one goes with the device, the older one may be its too.
  shows([...older, { ...older.find(k => k.id === made)!, id: 'newer', holder: laptop().id, addedSeq: 9n }]);
  expect([laptop().keyId, laptop().mayHoldKey]).toEqual(['newer', true]);
  shows(now);

  expect(flow.words.removeDevice(laptop()).message).toContain('its key is removed too');
  await flow.devices.remove(laptop());
  expect(flow.state.notice).toBeUndefined();
  expect([flow.devices.rows.map(d => d.name), session.libraryKeys.map(k => k.id)]).toEqual([['Phone'], [await keyIdOf(phoneKey)]]);
  owner.close(); phone.close();
}, 90_000);

test('the first key of an older library stays when its device goes, and the person hears its name', async () => {
  const { owner, settle, join, flowOf } = await flowLibrary(host);
  const phoneKey = await WebCryptoKeyProvider.generate(), phone = await join('Phone', { owner: phoneKey }), made = await keyIdOf(owner.owner);
  await addHeldKey(owner, phone, phoneKey, 'Phone');
  await settle(owner); await settle(phone);
  const flow = await flowOf(phone), { session } = phone;
  (session as unknown as { set(next: object): void }).set({ libraryKeys: session.libraryKeys.map(k => k.id === made ? { ...k, holder: undefined } : k) });
  await flow.devices.remove(flow.devices.rows.find(d => d.name === 'Laptop')!);
  expect(flow.state.notice).toEqual({ kind: 'deviceMayHoldKey', name: 'Owner' });
  expect(flow.words.notice(flow.state.notice!)).toContain('a key called “Owner” stays. Check Keys');
  expect(flow.devices.rows.map(d => d.name)).toEqual(['Phone']);
  expect(session.libraryKeys.some(k => k.id === made)).toBe(true);
  owner.close(); phone.close();
}, 90_000);
