// A passkey added from a browser, over the real relay on a clock the test moves: at once, or kept in this browser while the
// library's rules hold it and finished after a reload, asked for once.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { glue, type HomeTransport, init, type KeyAssertion, KeyCustodyError, keyIdOf, LibraryFlow, MemoryMedium, MemoryPrivateStore, type PasskeyRegistration, WebCryptoKeyProvider } from '../src/session/index.js';
import { BunRelayHost } from './relay-bun.ts';
import { approveByScan, Device, RelayHome, SoftPasskey } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });
const HOUR = 3_600_000;

async function library() {
  let now = Date.parse('2026-12-01T09:00:00Z');
  const clock = (): number => now;
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/passkeys-${crypto.randomUUID().slice(0, 8)}`, clock);
  const transport: HomeTransport = { send: async (request, signal) => {
    const answer = await relay.transport().send(request, signal);
    if (request.method !== 'GET') { now += 1000; await relay.tick(); }
    return answer;
  } };
  const homes = [{ endpoint: `${relay.base}/`, transport, request: async (account: string) => { await relay.start(account, []); return relay.memberRequest(account); } }];
  const medium = new MemoryMedium(), privateStore = new MemoryPrivateStore();
  const passkey = await SoftPasskey.make(), id = await keyIdOf(passkey), made: PasskeyRegistration[] = [];
  let refuse = false;
  const flowOf = async (device: Device) => {
    const flow = new LibraryFlow(device.session, { appName: 'Notes', relyingParty: 'id.example.com', passkey: () => ({
      form: passkey.form, publicKeys: () => passkey.publicKeys(), keyDescriptor: () => passkey.keyDescriptor(), sign: () => passkey.sign(), sharedSecret: () => passkey.sharedSecret(), prf: salt => passkey.prf(salt),
      assert: (challenge, salt) => refuse ? Promise.reject(new KeyCustodyError('cancelled', 'closed')) : passkey.assert(challenge, salt),
    }), registerPasskey: async registration => { made.push(registration); return passkey; } });
    await flow.ownKey(); await flow.passkeys.load();
    return flow;
  };
  const open = async (before?: Device) => {
    const device = await Device.make({ now: clock, homes, medium, privateStore, member: before?.member, owner: before?.owner });
    if (before) await device.session.restore(); else await device.session.create();
    device.session.stopSync();
    return device;
  };
  const settle = async (device: Device): Promise<void> => {
    for (let n = 0; n < 8; n++) { now += 1000; const ok = await device.session.syncNow(); await relay.tick(); if (ok && device.session.homeIssues.length === 0 && device.session.homeFaults.length === 0) return; }
    throw new Error(device.describe());
  };
  const device = await open();
  await settle(device);
  const opensAlone = (d: Device): boolean => d.session.state.libraryOwnerSlots.some(slot => slot.length === 1 && slot[0] === id);
  return { device, passkey, id, made, clock, settle, open, flowOf, opensAlone, privateStore, homes, refusing: (value: boolean) => { refuse = value; }, later: (ms: number) => { now += ms; } };
}

test('a passkey is made for this library, asked for once, and opens it by itself', async () => {
  const { device, passkey, id, made, flowOf, opensAlone, homes, clock, refusing, settle, privateStore } = await library();
  const flow = await flowOf(device);
  refusing(true);
  expect(await flow.passkeys.add()).toBeUndefined();
  expect(flow.state.notice).toEqual({ kind: 'passkeyCancelled' });
  // Nothing was signed for it, so nothing is left to finish.
  expect(flow.passkeys.pending).toBeUndefined();
  expect(device.session.libraryKeys.length).toBe(1);
  refusing(false);

  expect(await flow.passkeys.add()).toBe('added');
  expect(flow.state.notice).toBeUndefined();
  expect(passkey.asked).toBe(1);
  expect(made[0]).toMatchObject({ rpId: 'id.example.com', account: device.session.libraryId, userName: 'LUFF library, made in Notes, December 2026', authorityOrigins: ['https://id.example.com'] });
  expect(opensAlone(device)).toBe(true);
  expect(flow.passkeys.pending).toBeUndefined();
  expect(await privateStore.list('pending')).toEqual([]);
  await settle(device);
  // Another device that has only the passkey changes the library with it.
  const other = await Device.make({ now: clock, homes, medium: device.medium, owner: passkey });
  await other.session.restore();
  other.session.stopSync();
  await other.session.removeLibraryKey(await keyIdOf(device.owner), []);
  await device.session.refresh();
  expect(device.session.libraryKeys.map(k => k.id)).toEqual([id]);
  device.close(); other.close();
}, 60_000);

test('a passkey that had to wait is finished after a reload, asked for once, and stopping or removing it ends the step', async () => {
  const { device, passkey, id, clock, settle, open, flowOf, opensAlone, refusing, later, privateStore } = await library();
  await device.session.performAct('delay.set', { seconds: 3600, veto: { key: await keyIdOf(device.owner) } });
  await settle(device);
  const flow = await flowOf(device);
  expect(await flow.passkeys.add()).toBe('waiting');
  expect(flow.state.notice).toMatchObject({ kind: 'keyWaiting' });
  const due = flow.passkeys.pending!.untilMs!;
  expect(due).toBeGreaterThan(clock());
  expect(flow.passkeys.pending).toMatchObject({ id, canFinish: false });
  expect(flow.keys.rows.at(-1)).toMatchObject({ id, kind: 'waiting', name: 'Passkey', waitingUntilMs: due, isUnfinished: true });
  expect(flow.words.notice(flow.state.notice!, clock())).toContain('” becomes a key at ');
  const asked = passkey.asked;
  expect(await flow.passkeys.finishAdding()).toBe('waiting');
  expect(passkey.asked).toBe(asked);
  device.close();

  // A reload in the meantime: this browser still knows the step.
  later(2 * HOUR);
  const again = await open(device), there = await flowOf(again);
  await settle(again);
  expect(there.passkeys.pending).toMatchObject({ id, canFinish: true });
  expect(opensAlone(again)).toBe(false);
  refusing(true);
  expect(await there.passkeys.finishAdding()).toBeUndefined();
  expect(there.state.notice).toEqual({ kind: 'passkeyCancelled' });
  expect(there.passkeys.pending).toMatchObject({ canFinish: true });
  expect(there.words.keyLine(there.keys.rows.find(k => k.id === id)!, clock())).toBe('Ready to finish adding');
  refusing(false);
  expect(await there.passkeys.finishAdding()).toBe('added');
  expect(passkey.asked).toBe(asked + 1);
  expect(opensAlone(again)).toBe(true);
  expect(there.passkeys.pending).toBeUndefined();
  expect(await privateStore.list('pending')).toEqual([]);

  // A change that adds it but that this browser didn't keep as its own is read whole first.
  const other = await library();
  await other.device.session.performAct('delay.set', { seconds: 3600, veto: { key: await keyIdOf(other.device.owner) } });
  await other.settle(other.device);
  const reading = await other.flowOf(other.device);
  expect(await reading.passkeys.add()).toBe('waiting');
  const note = JSON.parse(new TextDecoder().decode(await other.privateStore.read('pending-passkey.json'))) as { change?: string };
  expect(note.change).toBe(other.device.session.notices.waiting[0]!.id);
  other.device.close();
  await other.privateStore.write('pending-passkey.json', new TextEncoder().encode(JSON.stringify({ ...note, change: undefined })));
  other.later(2 * HOUR);
  const reopened = await other.open(other.device), unread = await other.flowOf(reopened);
  await other.settle(reopened);
  expect(unread.passkeys.pending).toMatchObject({ id: other.id, canFinish: false });
  expect(await unread.passkeys.finishAdding()).toBeUndefined();
  expect(unread.state.notice).toMatchObject({ kind: 'keyChangeUnread' });
  expect(reopened.session.libraryKeys.some(k => k.id === other.id)).toBe(false);
  await unread.keys.finish(unread.keys.waiting[0]!);
  expect(unread.state.notice).toBeUndefined();
  expect(unread.passkeys.pending).toMatchObject({ canFinish: true });
  expect(await unread.passkeys.finishAdding()).toBe('added');
  expect(other.opensAlone(reopened)).toBe(true);
  reopened.close();

  // One whose change is stopped is not added again later.
  await there.keys.remove(id);
  await settle(again); later(2 * HOUR); await settle(again);
  await there.keys.remove(id);
  expect(again.session.libraryKeys.some(k => k.id === id)).toBe(false);
  const second = await library();
  await second.device.session.performAct('delay.set', { seconds: 3600, veto: { key: await keyIdOf(second.device.owner) } });
  await second.settle(second.device);
  const stopping = await second.flowOf(second.device);
  expect(await stopping.passkeys.add()).toBe('waiting');
  await second.device.session.cancelChanges();
  await stopping.passkeys.settle();
  expect(stopping.passkeys.pending).toBeUndefined();
  expect(await second.privateStore.list('pending')).toEqual([]);
  again.close(); second.device.close();
}, 90_000);

test('a browser that was let in to use the library, not to change its keys, offers no key and says who does', async () => {
  const { device, flowOf, made, homes, clock } = await library();
  const guest = await Device.make({ now: clock, homes, medium: device.medium });
  await guest.session.restore();
  guest.session.stopSync();
  await approveByScan(guest.session, device.session);
  await guest.session.refresh();
  const flow = await flowOf(guest), owner = await flowOf(device);
  expect(guest.session.phase.kind).toBe('ready');
  expect([flow.canChangeKeys, owner.canChangeKeys]).toEqual([false, true]);
  const head = guest.session.state.namespaceRevisions['colophon.authority'];
  expect(await flow.passkeys.add()).toBeUndefined();
  expect(flow.state.notice).toEqual({ kind: 'ownerAddsPasskeys' });
  expect(flow.words.notice(flow.state.notice!)).toBe('Passkeys are added from a device that can change your library’s keys, such as the one that made it.');
  await flow.keys.remove(await keyIdOf(device.owner));
  expect(flow.state.notice?.kind).toBe('lastKey');
  expect(made).toEqual([]);
  expect(guest.session.state.namespaceRevisions['colophon.authority']).toBe(head!);
  expect(guest.session.libraryKeys.every(k => k.form === glue.SignForm.Raw)).toBe(true);
  device.close(); guest.close();
}, 60_000);

test('a browser that was only let in changes the library with one of its passkeys, at once and after a reload', async () => {
  const { device, passkey, id, homes, clock, flowOf, refusing, settle } = await library();
  await (await flowOf(device)).passkeys.add();
  await settle(device);
  // The browser: let in, with a key of its own that may only read and write.
  const medium = device.medium, privateStore = new MemoryPrivateStore();
  const browser = await Device.make({ now: clock, homes, medium, privateStore });
  await browser.session.restore(); browser.session.stopSync();
  await approveByScan(browser.session, device.session);
  await browser.session.refresh();
  const flow = await flowOf(browser);
  expect(flow.canChangeKeys).toBe(false);
  expect(flow.passkeys.usable).toEqual([id]);
  expect(flow.keys.rows.map(k => k.canUseHere)).toEqual([undefined, true]);

  // A page at an address that the passkey may not sign from isn't offered it.
  const { location } = globalThis;
  Object.defineProperty(globalThis, 'location', { value: { origin: 'https://elsewhere.example.com' }, configurable: true });
  try { expect(flow.passkeys.usable).toEqual([]); } finally { Object.defineProperty(globalThis, 'location', { value: location, configurable: true }); }

  refusing(true);
  expect(await flow.passkeys.use()).toBeUndefined();
  expect(flow.state.notice).toEqual({ kind: 'passkeyCancelled' });
  expect(flow.canChangeKeys).toBe(false);
  refusing(false);
  // An answer counts only from this passkey, for this question, at an address of the library's, with its person verified.
  const stranger = await SoftPasskey.make(), real = passkey.assert.bind(passkey);
  const wrong: ((challenge: string) => Promise<KeyAssertion>)[] = [
    challenge => stranger.assert(challenge),
    () => real('AAAA'),
    challenge => passkey.assertUnverified(challenge),
    challenge => passkey.assertAt('https://elsewhere.example.com', challenge),
  ];
  for (const assert of wrong) {
    passkey.assert = assert;
    expect(await flow.passkeys.use()).toBeUndefined();
    expect(flow.state.notice).toEqual({ kind: 'passkeyCancelled' });
    expect(flow.canChangeKeys).toBe(false);
    expect(await privateStore.list('library-passkey')).toEqual([]);
  }
  passkey.assert = real;
  const asked = passkey.asked;
  expect(await flow.passkeys.use()).toBe(true);
  expect(passkey.asked).toBe(asked + 1);
  expect(flow.state.notice).toEqual({ kind: 'passkeyInUse' });
  expect(flow.canChangeKeys).toBe(true);
  expect(flow.passkeys.usable).toEqual([]);
  // The browser that made the library is gone: this one removes its key, signing with the passkey.
  await flow.keys.remove(await keyIdOf(device.owner));
  expect(flow.state.notice).toBeUndefined();
  expect(browser.session.libraryKeys.map(k => k.id)).toEqual([id]);

  // A reload asks for nothing, and what is kept is only which passkey it is.
  const before = passkey.asked;
  expect(JSON.parse(new TextDecoder().decode(await privateStore.read('library-passkey.json')))).toEqual({ account: browser.session.libraryId, id });
  browser.close();
  const again = await Device.make({ now: clock, homes, medium, privateStore, member: browser.member });
  await again.session.restore(); again.session.stopSync();
  const there = await flowOf(again);
  expect(there.canChangeKeys).toBe(true);
  expect(passkey.asked).toBe(before);

  // Another key of the library puts the passkey out: this browser changes nothing any more, and forgets the choice.
  const phone = await WebCryptoKeyProvider.generate();
  await again.session.addController(phone, 'Phone', [glue.ControllerRole.Approve, glue.ControllerRole.Control]);
  const other = await Device.make({ now: clock, homes, medium, owner: phone });
  await other.session.restore(); other.session.stopSync();
  await other.session.removeLibraryKey(id, []);
  await again.session.refresh(); await there.passkeys.settle();
  expect(there.canChangeKeys).toBe(false);
  expect(there.passkeys.usable).toEqual([]);
  expect(there.ownKeyNow).not.toBe(id);
  expect(await privateStore.list('library-passkey')).toEqual([]);
  other.close();
  device.close(); again.close();
}, 90_000);
