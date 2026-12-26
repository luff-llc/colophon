// The library's keys and what waits to change it, for a browser that holds one of them, over the real relay on a clock the
// test moves: what is listed with its dates, that a change is finished only as it was read, and that stopping stops it.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { glue, HomeTransportError, type HomeTransport, init, keyIdOf, LibraryFlow, MemoryMedium, WebCryptoKeyProvider } from '../src/session/index.js';
import { authorityOnly } from './journey.ts';
import { BunRelayHost } from './relay-bun.ts';
import { approveByCode, Device, note, RelayHome, SoftPasskey } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });
const HOUR = 3_600_000, OWNER = [glue.ControllerRole.Approve, glue.ControllerRole.Control];

async function library() {
  let now = Date.parse('2026-12-01T09:00:00Z');
  const clock = (): number => now;
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/keys-${crypto.randomUUID().slice(0, 8)}`, clock);
  // The home records what it takes at once, as one with its own timer does a moment later.
  const transport: HomeTransport = { send: async (request, signal) => {
    const answer = await relay.transport().send(request, signal);
    if (request.method !== 'GET') { now += 1000; await relay.tick(); }
    return answer;
  } };
  const homes = [{ endpoint: `${relay.base}/`, transport, request: async (account: string) => { await relay.start(account, []); return relay.memberRequest(account); } }];
  const owner = await Device.make({ now: clock, homes, namespaces: ['notes', 'tasks'] });
  const settle = async (device: Device): Promise<void> => {
    for (let n = 0; n < 8; n++) { now += 1000; const ok = await device.session.syncNow(); await relay.tick(); if (ok && device.session.homeIssues.length === 0 && device.session.homeFaults.length === 0) return; }
    throw new Error(device.describe());
  };
  await owner.session.create();
  owner.session.stopSync();
  await settle(owner);
  const flowOf = async (device: Device, passkeys: SoftPasskey[] = []) => {
    const ids = new Map<string, SoftPasskey>();
    for (const key of passkeys) ids.set(await keyIdOf(key), key);
    const flow = new LibraryFlow(device.session, { appName: 'Notes', relyingParty: 'id.example.com', passkey: key => ids.get(glue.account_key_id(key.signing))! });
    await flow.ownKey(); await flow.keys.refreshDates();
    return flow;
  };
  /** From now on a change waits an hour. */
  const slow = async () => { await owner.session.performAct('delay.set', { seconds: 3600, veto: { key: await keyIdOf(owner.owner) } }); await settle(owner); };
  return { owner, relay, transport, clock, settle, slow, flowOf, later: (ms: number) => { now += ms; } };
}

test('keys are listed with their dates, and one is removed at once, but never the last', async () => {
  const { owner, clock, settle, flowOf } = await library();
  const flow = await flowOf(owner), made = clock();
  const [own] = flow.keys.rows;
  expect(own).toMatchObject({ kind: 'thisDevice', changesKeys: true, isLastOwner: true, isBeingRemoved: false });
  expect(Math.abs(own!.madeMs! - made)).toBeLessThan(60_000);
  await flow.keys.remove(own!.id);
  expect(flow.state.notice).toEqual({ kind: 'lastKey' });

  const tablet = await WebCryptoKeyProvider.generate(), passkey = await SoftPasskey.make();
  await owner.session.addController(tablet, 'Ana’s tablet', OWNER);
  await owner.session.addController(passkey, 'Whatever a tool wrote', OWNER);
  await settle(owner);
  await flow.keys.refreshDates();
  expect(flow.keys.rows.map(k => [k.kind, flow.words.keyName(k), k.isLastOwner, k.madeMs !== undefined])).toEqual([
    ['thisDevice', 'This browser', false, true], ['otherDevice', 'Ana’s tablet', false, true], ['passkey', 'Passkey', false, true]]);
  expect(flow.words.keyLine(flow.keys.rows[1]!, clock())).toBe('Made today');
  await flow.keys.remove(await keyIdOf(tablet));
  expect(flow.state.notice).toBeUndefined();
  expect(flow.keys.rows.map(k => k.kind)).toEqual(['thisDevice', 'passkey']);
  owner.close();
}, 60_000);

test('a key or an access that waits says until when, is finished once it is due, and stopping stops it', async () => {
  const { owner, clock, settle, slow, flowOf, later } = await library();
  const flow = await flowOf(owner);
  await slow();
  const tablet = await WebCryptoKeyProvider.generate(), id = await keyIdOf(tablet);
  await owner.session.addController(tablet, 'Ana’s tablet', OWNER);
  const unrecorded = flow.keys.waiting[0]!;
  expect(unrecorded).toMatchObject({ isRecorded: false, finish: 'later' });
  expect(flow.words.waitingChange(unrecorded, clock()).lines.some(l => l.includes('hasn’t recorded it yet'))).toBe(true);
  await settle(owner);
  const [change] = flow.keys.waiting;
  expect(change).toMatchObject({ isRecorded: true, finish: 'later', madeBy: { isThisDevice: true }, does: { addsKeys: [{ key: { name: 'Ana’s tablet' }, changesRules: true }], mayDoMore: true } });
  const row = flow.keys.rows.find(k => k.id === id)!;
  expect(row).toEqual({ id, kind: 'waiting', name: 'Ana’s tablet', changesKeys: false, isLastOwner: false, waitingUntilMs: change!.dueMs, isBeingRemoved: false, isRemovedWithMore: false });
  expect(flow.words.keyLine(row, clock())).toContain('Waiting: becomes a key at ');
  await flow.keys.finish(change!);
  expect(flow.state.notice).toEqual({ kind: 'changeWaiting', dueMs: change!.dueMs });

  // Another change came after the list was read: neither is stopped until the person has read both.
  const shown = flow.keys.waiting;
  await owner.session.addController(await WebCryptoKeyProvider.generate(), 'Another tablet', OWNER);
  await flow.keys.stop(shown);
  expect(flow.state.notice).toEqual({ kind: 'waitingChanged' });
  expect(flow.keys.waiting.length).toBe(2);
  await flow.keys.stop(flow.keys.waiting);
  expect(flow.state.notice).toBeUndefined();
  expect(flow.keys.waiting).toEqual([]);
  expect(flow.keys.rows.some(k => k.id === id)).toBe(false);
  await settle(owner);
  later(2 * HOUR);
  await settle(owner);
  expect(flow.keys.rows.some(k => k.id === id)).toBe(false);
  await flow.keys.finish(change!);
  expect(flow.state.notice).toEqual({ kind: 'changeNoLongerWaits' });
  owner.close();
}, 60_000);

test('a removal that waits is finished by another device, only as it was read and while the homes answer', async () => {
  const { owner, relay, transport, clock, settle, slow, flowOf, later } = await library();
  const tablet = await Device.make({ now: clock, namespaces: ['notes', 'tasks'], medium: authorityOnly(owner.medium as MemoryMedium), homes: [{ endpoint: `${relay.base}/`, transport }] });
  await owner.session.addController(tablet.owner, 'Ana’s tablet', OWNER);
  const passkey = await SoftPasskey.make();
  await owner.session.addController(passkey, 'Passkey', OWNER);
  await settle(owner);
  await tablet.session.restore();
  tablet.session.stopSync();
  await approveByCode(tablet.session, owner.session, '{"records":[{"access":"write","namespace":"notes"}]}');
  await settle(owner); await settle(tablet);
  await slow();
  const flow = await flowOf(owner, [passkey]), there = await flowOf(tablet, [passkey]), id = await keyIdOf(passkey);
  await flow.keys.remove(id);
  const removal = flow.keys.rows.find(k => k.id === id)!;
  expect(flow.state.notice).toMatchObject({ kind: 'keyRemovalWaiting', key: { id } });
  expect(removal).toMatchObject({ isBeingRemoved: true, isRemovedWithMore: false });
  await settle(owner); await settle(tablet);
  const read = there.keys.waiting[0]!;
  expect(read).toMatchObject({ madeBy: { isThisDevice: false }, does: { removesKeys: [{ id, name: 'Passkey' }], mayDoMore: false } });
  later(2 * HOUR);

  // What the person read is something else: nothing is signed.
  await there.keys.finish({ ...read, does: { ...read.does, removesKeys: [] } });
  expect(there.state.notice).toEqual({ kind: 'changeReadsDifferently' });
  const { touch } = relay;
  relay.touch = () => Promise.reject(new HomeTransportError('offline', 'no network'));
  await there.keys.finish(read);
  expect(there.state.notice).toEqual({ kind: 'couldNotFinish', cause: 'homeUnreachable' });
  expect(tablet.session.libraryKeys.some(k => k.id === id)).toBe(true);
  relay.touch = touch;
  await there.keys.finish(read);
  expect(there.state.notice).toBeUndefined();
  expect(there.keys.waiting).toEqual([]);
  expect(there.keys.rows.some(k => k.id === id)).toBe(false);
  owner.close(); tablet.close();
}, 60_000);

test('a change that would take back what someone wrote stays waiting, and one that removes this browser’s key is finished elsewhere', async () => {
  const { owner, relay, transport, clock, settle, slow, flowOf, later } = await library();
  const phone = await Device.make({ now: clock, medium: authorityOnly(owner.medium as MemoryMedium), homes: [{ endpoint: `${relay.base}/`, transport }] });
  await phone.session.restore();
  phone.session.stopSync();
  await approveByCode(phone.session, owner.session, '{"records":[{"access":"write","namespace":"notes"}]}');
  const tablet = await WebCryptoKeyProvider.generate();
  await owner.session.addController(tablet, 'Ana’s tablet', OWNER);
  await settle(owner); await settle(phone);
  await slow();
  const flow = await flowOf(owner);
  await owner.session.performAct('device.remove', { key: phone.session.memberId });
  await settle(owner); await settle(phone);
  await note(phone.session, 'late');
  await settle(phone);
  later(2 * HOUR);
  const [removal] = flow.keys.waiting;
  expect(removal).toMatchObject({ finish: 'now', does: { putsOut: [{ id: phone.session.memberId }], takesWriting: true } });
  await flow.keys.finish(removal!);
  expect(flow.state.notice).toEqual({ kind: 'changeStaysWaiting' });
  expect(flow.keys.waiting.length).toBe(1);

  await flow.keys.stop(flow.keys.waiting);
  await flow.keys.remove(await keyIdOf(owner.owner));
  await settle(owner);
  later(2 * HOUR);
  const [own] = flow.keys.waiting;
  expect(own).toMatchObject({ finish: 'elsewhere' });
  await flow.keys.finish(own!);
  expect(flow.state.notice).toEqual({ kind: 'changeNotFinishedHere' });
  expect(flow.keys.waiting.length).toBe(1);
  owner.close(); phone.close();
}, 60_000);

test('of two removals that wait, only one can take effect: a key that changes the library stays', async () => {
  const { owner, settle, slow, flowOf, later } = await library();
  const flow = await flowOf(owner), { session } = owner;
  const tablet = await WebCryptoKeyProvider.generate(), other = await keyIdOf(tablet), own = await keyIdOf(owner.owner);
  await session.addController(tablet, 'Ana’s tablet', OWNER);
  await settle(owner);
  await slow();
  // Neither is the last key while both removals only wait.
  for (const id of [other, own]) {
    await flow.keys.remove(id);
    expect(flow.state.notice).toMatchObject({ kind: 'keyRemovalWaiting', key: { id } });
  }
  await settle(owner);
  expect(flow.keys.waiting.map(w => w.isRecorded)).toEqual([true, true]);
  later(2 * HOUR);
  // The one that takes effect ends the other, which was made for the rules before it. Asked for by hand, past the flow.
  const removes = (id: string) => session.notices.waiting.find(w => w.dropsKeys.includes(id))!.id, ownRemoval = removes(own);
  await session.enactChange(removes(other));
  expect(session.notices.waiting).toEqual([]);
  for (const asSigned of [false, true]) expect(await session.enactChange(ownRemoval, [], asSigned).then(() => 'done', () => 'refused')).toBe('refused');
  // The last one can't be removed any more, by the flow or by the act itself.
  await flow.keys.remove(own);
  expect(flow.state.notice).toEqual({ kind: 'lastKey' });
  expect(await session.performAct('key.remove', { key: own }).then(() => 'done', () => 'refused')).toBe('refused');
  expect(session.libraryKeys.map(k => k.id)).toEqual([own]);
  owner.close();
}, 60_000);
