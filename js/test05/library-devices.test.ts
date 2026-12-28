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
  // Keys goes on saying it when the notice is gone.
  flow.dismissNotice();
  expect(flow.keys.ofRemovedDevices.map(k => [k.id, k.removedHolder])).toEqual([[await keyIdOf(phoneKey), { name: 'Phone', isCertain: true, mayBeBack: false }]]);
  expect(flow.words.keyLine(flow.keys.ofRemovedDevices[0]!)).toContain('its device was removed');
  expect(flow.words.removedDeviceKey(flow.keys.ofRemovedDevices[0]!)).toBe('“Phone” was removed, but its key can still change your library. Open Keys and remove “Phone”.');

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
  const asks = flow.words.removeDevice(phones()[0]!);
  expect(asks.message).toContain('It may also hold a key of your library, which stays: check Keys afterwards.');
  // Only the key the library was made with is offered: here nothing but a name speaks for it.
  expect([asks.alsoKey, phones()[0]!.offeredKey]).toEqual([undefined, undefined]);
  await flow.devices.remove(phones()[0]!);
  expect(flow.state.notice).toEqual({ kind: 'deviceMayHoldKey', name: 'Phone' });
  expect(flow.words.notice(flow.state.notice!)).toContain('a key called “Phone” stays. Check Keys');
  expect([phones(), isKey()]).toEqual([[], true]);
  expect(flow.keys.ofRemovedDevices.map(k => k.removedHolder)).toEqual([{ name: 'Phone', isCertain: false, mayBeBack: false }]);

  const second = await join('Phone');
  expect(phones().map(d => [d.id, d.keyId, d.mayHoldKey])).toEqual([[second.session.memberId, undefined, true]]);
  expect(flow.keys.ofRemovedDevices).toEqual([]);
  // Nobody was shown a choice.
  await flow.devices.remove(phones()[0]!, { alsoKey: true });
  expect(flow.state.notice).toEqual({ kind: 'couldNotFinish', cause: 'changedMeanwhile' });
  expect([phones().length, isKey()]).toEqual([1, true]);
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
  expect(flow.words.removeDevice(laptop()).message).toContain('It may also hold the key “Owner” of your library, which stays');
  expect(flow.words.removeDevice(laptop()).alsoKey).toBe('Also remove the key “Owner”');
  // Not for a computer, whose key the tool there works with, nor for one whose name another device has.
  const { id } = laptop(), people = session.members, called = (label: string) => people.map(m => m.id === id ? { ...m, label } : m);
  const lists = (members: typeof people) => (session as unknown as { set(next: { members: typeof people }): void }).set({ members });
  lists(called("Owner's device"));
  expect(flow.devices.rows.map(d => [d.mayHoldKey, d.offeredKey])).toEqual([[true, undefined], [undefined, undefined]]);
  lists(called('Phone'));
  expect(flow.devices.rows[0]!.offeredKey).toBeUndefined();
  // Removed, and one of its name let in under a new ID: the key may be either's.
  lists([...people.map(m => m.id === id ? { ...m, revokedAt: 8n } : m), { ...people.find(m => m.label === 'Laptop')!, id: 'back', since: 9n }]);
  expect(flow.keys.ofRemovedDevices.map(k => k.removedHolder)).toEqual([{ name: 'Laptop', isCertain: false, mayBeBack: true }]);
  expect(flow.words.removedDeviceKey(flow.keys.ofRemovedDevices[0]!)).toContain('if one shows it as its own key, keep it. If none does, remove it.');
  // It came back under another name: one let in since may be it. One that was in before is another.
  const out = people.map(m => m.id === id ? { ...m, revokedAt: 8n } : m), pad = people.find(m => m.id === id)!;
  lists([...out, { ...pad, id: 'back', label: 'New laptop', since: 9n }]);
  expect(flow.keys.ofRemovedDevices.map(k => k.removedHolder?.mayBeBack)).toEqual([true]);
  lists([...out, { ...pad, id: 'other', label: 'Pad', since: 7n }]);
  expect(flow.keys.ofRemovedDevices.map(k => k.removedHolder?.mayBeBack)).toEqual([false]);
  expect(flow.words.removedDeviceKey(flow.keys.ofRemovedDevices[0]!)).toContain('and if it was that device’s, remove “Owner”.');
  // A computer called after the key works with it, whichever device was first: nobody is told to remove it.
  const first = { ...pad, label: 'Owner' }, computer = { ...pad, id: 'computer', label: "Owner's device", since: 6n }, others = people.filter(m => m.id !== id);
  lists([...others, first, computer]);
  expect(flow.devices.rows.map(d => [d.name, d.mayHoldKey, d.offeredKey]).sort()).toEqual([["Owner's device", true, undefined], ['Owner', undefined, undefined], ['Phone', undefined, undefined]]);
  lists([...others, { ...first, revokedAt: 8n }, computer]);
  expect(flow.keys.ofRemovedDevices).toEqual([]);
  // A computer that got a key of its own later, under the same name: the first key is still the first device's.
  shows([...older, { ...older.find(k => k.id === made)!, id: 'later', addedSeq: 9n }]);
  expect(flow.keys.ofRemovedDevices.map(k => [k.id, k.removedHolder?.name])).toEqual([[made, 'Owner']]);
  lists([...others, first, computer]);
  expect(flow.devices.rows.filter(d => d.name !== 'Phone').map(d => [d.name, d.mayHoldKey, d.offeredKey?.id]).sort()).toEqual([["Owner's device", undefined, undefined], ['Owner', true, made]]);
  shows(older);
  // An app that made the library: its access goes, the key stays, and that is said.
  lists(people.map(m => m.label === 'Laptop' ? { ...m, kind: glue.AccountMemberKind.App } : m));
  expect(flow.access.rows.map(a => a.mayHoldKey)).toEqual([true]);
  expect(flow.words.removeAccess(flow.access.rows[0]!).message).toContain('It may also hold a key of your library, which stays');
  lists(people);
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
  expect(flow.keys.ofRemovedDevices.map(k => k.id)).toEqual([made]);
  owner.close(); phone.close();
}, 90_000);

/** A phone's view of a library whose first key, a laptop's, names nobody, as one made before keys named their device. */
async function olderLibrary() {
  const all = await flowLibrary(host), { owner, settle, join, flowOf } = all;
  const phoneKey = await WebCryptoKeyProvider.generate(), phone = await join('Phone', { owner: phoneKey }), made = await keyIdOf(owner.owner);
  await addHeldKey(owner, phone, phoneKey, 'Phone');
  await settle(owner); await settle(phone);
  const passkey = await SoftPasskey.make();
  await owner.session.appointKey(passkey, 'Passkey');
  await settle(owner); await settle(phone);
  const flow = await flowOf(phone, [passkey]), { session } = phone;
  (session as unknown as { set(next: object): void }).set({ libraryKeys: session.libraryKeys.map(k => k.id === made ? { ...k, holder: undefined } : k) });
  return { ...all, phone, flow, made, laptop: () => flow.devices.rows.find(d => d.name === 'Laptop') };
}

test('the first key of an older library goes with its device when the person says so', async () => {
  const { owner, phone, flow, made, laptop } = await olderLibrary();
  await flow.devices.remove(laptop()!, { alsoKey: true });
  expect(flow.state.notice).toBeUndefined();
  expect([laptop(), phone.session.libraryKeys.some(k => k.id === made)]).toEqual([undefined, false]);
  owner.close(); phone.close();
}, 90_000);

test('when the chosen key can’t be removed, the device is out and the person hears which key stays', async () => {
  const { owner, phone, flow, made, laptop, state } = await olderLibrary();
  // The key's removal makes the passkey's lock again, and the person closes its prompt.
  state.refusing = true;
  await flow.devices.remove(laptop()!, { alsoKey: true });
  expect(laptop()).toBeUndefined();
  expect(flow.state.notice).toMatchObject({ kind: 'deviceKeyStays', wasChosen: true, key: { id: made } });
  expect(flow.words.notice(flow.state.notice!)).toContain(', which you chose to remove too, is still a key of your library');
  expect(phone.session.libraryKeys.some(k => k.id === made)).toBe(true);
  expect(flow.keys.ofRemovedDevices.map(k => k.id)).toEqual([made]);
  owner.close(); phone.close();
}, 90_000);
