// The devices of a library as a browser with one of its keys lists and removes them, over the real relay.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { type AsyncKeyProvider, glue, init, keyIdOf, WebCryptoKeyProvider } from '../src/session/index.js';
import { descriptorView, keyDescriptorOf } from '../src/session/keys.js';
import { flowLibrary } from './flow-library.ts';
import { BunRelayHost } from './relay-bun.ts';
import { type Device, SoftPasskey } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });
const OWNER = [glue.ControllerRole.Approve, glue.ControllerRole.Control];
/** Makes `key` a key of the library that names `device` as its holder, as Make This Device a Key does on a phone. */
async function addHeldKey(owner: Device, device: Device, key: AsyncKeyProvider, label: string): Promise<void> {
  const account = owner.session.libraryId!;
  const offered = glue.account_controller_json(new glue.ControllerSpec(descriptorView(await keyDescriptorOf(key)), label, OWNER, false, device.session.memberId, []));
  const proof = new glue.Signature(await key.sign(glue.account_new_key_statement(account, offered)), undefined, undefined);
  await owner.session.performAct('device.add', { key: JSON.parse(glue.account_proven_key_json(account, offered, proof)) as unknown, standing: 'owner' });
}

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
