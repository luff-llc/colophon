// Changes that wait out the library's delay: when one takes effect it leaves nothing owed (the reader has the keys, the
// lock a removed key opened is replaced), and a device that can't store it says so.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { type AdditionalController, type HomeTransport, glue, HomeTransportError, init, type LeftBehind, keyIdOf, MemoryMedium, plain, WebCryptoKeyProvider } from '../src/session/index.js';
import { authorityOnly } from './journey.ts';
import { BunRelayHost } from './relay-bun.ts';
import { admitted, approveByCode, Device, equal, note, RelayHome, sleep, SoftPasskey } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });

/** One owner device with a home on a clock the test moves, whose changes wait an hour. */
async function library(more: { medium?: MemoryMedium; additional?: AdditionalController[]; namespaces?: string[]; through?: (home: HomeTransport) => HomeTransport } = {}) {
  let now = Date.parse('2026-11-20T09:00:00Z');
  const clock = (): number => now;
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/waiting-${crypto.randomUUID().slice(0, 8)}`, clock);
  const homes = [{ endpoint: `${relay.base}/`, transport: more.through?.(relay.transport()) ?? relay.transport(),
    request: async (account: string) => { await relay.start(account, []); return relay.memberRequest(account); } }];
  const owner = await Device.make({ now: clock, namespaces: more.namespaces ?? ['notes', 'tasks'], homes, medium: more.medium,
    additional: more.additional });
  const settle = async (device: Device): Promise<void> => {
    for (let n = 0; n < 8; n++) {
      now += 1000;
      const ok = await device.session.syncNow();
      await relay.tick();
      if (ok && device.session.phase.kind === 'ready' && device.session.homeIssues.length === 0 && device.session.homeFaults.length === 0) return;
    }
    throw new Error(`did not settle: ${device.describe()}`);
  };
  await owner.session.create();
  owner.session.stopSync();
  await settle(owner);
  return { owner, relay, clock, settle, later: (ms: number) => { now += ms; } };
}

test('a member given more while changes wait has the keys once the change takes effect by itself', async () => {
  const { owner, relay, clock, settle, later } = await library();
  const reader = await Device.make({ now: clock, medium: authorityOnly(owner.medium as MemoryMedium), namespaces: ['notes', 'tasks'],
    homes: [{ endpoint: `${relay.base}/`, transport: relay.transport() }] });
  try {
    await owner.session.perform({ namespace: 'tasks', kind: 'note.put', payloadJson: JSON.stringify({ id: 'a', text: 'a' }) }, owner.session.observedRevision);
    await reader.session.restore();
    reader.session.stopSync();
    await approveByCode(reader.session, owner.session, '{"records":[{"access":"read","namespace":"notes"}]}');
    await settle(owner); await settle(reader); await settle(reader);
    await expect(admitted(reader.session, 'tasks')).rejects.toThrow();

    await owner.session.performAct('delay.set', { seconds: 3600, veto: { key: await keyIdOf(owner.owner) } });
    await owner.session.performAct('member.access', { member: reader.session.memberId, records: [{ namespace: 'tasks', access: 'read' }] });
    equal(owner.session.notices.waiting.length, 1, 'the change waits');
    await settle(owner);
    await owner.session.worker.recordDue();
    equal((await owner.session.worker.refresh()).notices.waiting.length, 1, 'not before its time');
    later(3_700_000);
    const after = await owner.session.worker.recordDue();
    equal(after.notices.waiting.length, 0, 'in force without a tap');
    expect(after.notices.owed).toEqual([]);
    await settle(owner); await settle(reader); await settle(reader);
    equal(await admitted(reader.session, 'tasks'), 1, 'the reader opens what was written before');
  } finally { owner.close(); reader.close(); }
}, 60_000);

test('access that ran out leaves a new key owed, and the next sync of the owner makes it once', async () => {
  const { owner, relay, clock, settle, later } = await library();
  const guest = await Device.make({ now: clock, medium: authorityOnly(owner.medium as MemoryMedium), namespaces: ['notes', 'tasks'],
    homes: [{ endpoint: `${relay.base}/`, transport: relay.transport() }] });
  try {
    await guest.session.restore();
    guest.session.stopSync();
    const ends = new Date(Math.floor((clock() + 3_600_000) / 1000) * 1000).toISOString().replace('.000Z', 'Z');
    await approveByCode(guest.session, owner.session, `{"expires":"${ends}","records":[{"access":"read","namespace":"notes"}]}`);
    await settle(owner); await settle(guest);
    const entries = (): number => owner.medium.listing().filter(e => e.path.startsWith('authority/')).length;
    const before = entries();
    await settle(owner);
    equal(entries(), before, 'nothing is owed while the access lasts');
    later(3_700_000);
    await settle(owner);
    equal(entries(), before + 1, 'one new key');
    equal(await owner.session.worker.keepUp(), false, 'and nothing more is owed');
    await settle(owner);
    equal(entries(), before + 1, 'still one');
    equal(owner.session.lastError, undefined, 'without an error');
  } finally { owner.close(); guest.close(); }
}, 60_000);

test('a home that refuses the key the library owes gets it once, not with every sync', async () => {
  let refusing = false, sent = 0, status = 422;
  const { owner, relay, clock, settle, later } = await library({ through: home => ({ send: async (request, signal) => {
    if (!refusing || request.method !== 'POST' || !request.url.endsWith('/authority')) return home.send(request, signal);
    sent++;
    return { status, headers: [], body: new TextEncoder().encode('{"result":"malformed"}') };
  } }) });
  const guest = await Device.make({ now: clock, medium: authorityOnly(owner.medium as MemoryMedium), namespaces: ['notes', 'tasks'],
    homes: [{ endpoint: `${relay.base}/`, transport: relay.transport() }] });
  try {
    await guest.session.restore();
    guest.session.stopSync();
    const ends = new Date(Math.floor((clock() + 3_600_000) / 1000) * 1000).toISOString().replace('.000Z', 'Z');
    await approveByCode(guest.session, owner.session, `{"expires":"${ends}","records":[{"access":"read","namespace":"notes"}]}`);
    await settle(owner);
    later(3_700_000);
    refusing = true;
    for (let n = 0; n < 3; n++) await settle(owner);
    equal(sent, 1, 'signed and sent once');
    equal(owner.session.notices.heldOff, 'malformed', 'the person can see that the home refuses');
    await owner.session.retryHeldOff();
    equal(owner.session.notices.heldOff, undefined, 'the person asks for it now');
    for (let n = 0; n < 2; n++) await settle(owner);
    equal(sent, 2, 'so it is sent again, once');
    later(86_500_000);
    for (let n = 0; n < 2; n++) await settle(owner);
    equal(sent, 3, 'and once more a day later');
    later(86_500_000);
    status = 409;
    for (let n = 0; n < 2; n++) await settle(owner);
    equal(sent, 4, 'another device came first, says the home');
    equal(owner.session.notices.heldOff, undefined, 'the next sync settles that');
    equal(await owner.session.worker.retryHeldOff(), undefined, 'so there is nothing to try');
    for (let n = 0; n < 2; n++) await settle(owner);
    equal(sent, 4, 'and it is kept, untold');
    later(3_700_000);
    await settle(owner);
    equal(sent, 4, 'not sent again');
    equal(owner.session.notices.heldOff, 'fork', 'but it stays');
    refusing = false;
    const notes = owner.session.worker as unknown as { journal: { refused: unknown[] } };
    equal(notes.journal.refused.length, 0, 'nobody asked for it, so nobody is told that it was made');
    // A change of the library ends the wait.
    await owner.session.addNamespaces([{ namespace: 'work', kinds: [{ name: 'task', version: 1, merge: 'replace', maxBytes: 120, required: ['status'], fields: { status: { type: 'string' } } }] }]);
    for (let n = 0; n < 2; n++) await settle(owner);
    equal(owner.session.notices.heldOff, undefined, 'over');
    equal(await owner.session.worker.keepUp(), false, 'nothing is owed');
  } finally { owner.close(); guest.close(); }
}, 60_000);

test('a member who loses one section keeps the others open', async () => {
  const { owner, relay, clock, settle } = await library();
  const reader = await Device.make({ now: clock, medium: authorityOnly(owner.medium as MemoryMedium), namespaces: ['notes', 'tasks'],
    homes: [{ endpoint: `${relay.base}/`, transport: relay.transport() }] });
  try {
    await note(owner.session, 'kept');
    await reader.session.restore();
    reader.session.stopSync();
    await approveByCode(reader.session, owner.session, '{"records":[{"access":"read","namespace":"notes"},{"access":"read","namespace":"tasks"}]}');
    await settle(owner); await settle(reader); await settle(reader);
    equal(await admitted(reader.session, 'tasks'), 0, 'both are open');
    const limit = (scope: Record<string, string>) => owner.session.performAct('member.limit', { member: reader.session.memberId, scope });
    await limit({ notes: 'read' });
    await settle(owner);
    for (let n = 0; n < 2; n++) await settle(reader);
    equal(reader.session.phase.kind, 'ready', 'still in');
    equal(await admitted(reader.session), 1, 'and reads what it may');
    await expect(admitted(reader.session, 'tasks')).rejects.toThrow();
  } finally { owner.close(); reader.close(); }
}, 60_000);

test('a change stays waiting where this device can’t hand out the keys it gives', async () => {
  const { owner, relay, clock, settle, later } = await library();
  const reader = await Device.make({ now: clock, medium: authorityOnly(owner.medium as MemoryMedium), namespaces: ['notes', 'tasks'],
    homes: [{ endpoint: `${relay.base}/`, transport: relay.transport() }] });
  const upkeep = glue.AccountEngine.prototype.begin_upkeep;
  const held = Object.getOwnPropertyDescriptor(glue.Owed.prototype, 'held')!;
  try {
    await reader.session.restore();
    reader.session.stopSync();
    await approveByCode(reader.session, owner.session, '{"records":[{"access":"read","namespace":"notes"}]}');
    await settle(owner);
    await owner.session.performAct('delay.set', { seconds: 3600, veto: { key: await keyIdOf(owner.owner) } });
    await owner.session.performAct('member.access', { member: reader.session.memberId, records: [{ namespace: 'tasks', access: 'read' }] });
    await settle(owner);
    later(3_700_000);
    let tries = 0;
    // This device lacks a key that the change gives.
    Object.defineProperty(glue.Owed.prototype, 'held', { ...held, get: () => false });
    glue.AccountEngine.prototype.begin_upkeep = () => { tries++; return undefined; };
    for (let n = 0; n < 2; n++) equal((await owner.session.worker.recordDue()).notices.waiting.length, 1, 'it stays waiting');
    equal(tries, 1, 'and the owner’s key is not tried again until the library changes');
    await expect(owner.session.enactChange(owner.session.notices.waiting[0]!.id)).rejects.toThrow('Finish it on a device that can');
    glue.AccountEngine.prototype.begin_upkeep = upkeep;
    Object.defineProperty(glue.Owed.prototype, 'held', held);
    await owner.session.enactChange(owner.session.notices.waiting[0]!.id);
    equal(owner.session.notices.waiting.length, 0, 'a key that can finishes it');
    expect(owner.session.notices.owed).toEqual([]);
  } finally { glue.AccountEngine.prototype.begin_upkeep = upkeep; Object.defineProperty(glue.Owed.prototype, 'held', held); owner.close(); reader.close(); }
}, 60_000);

test('a change that someone couldn’t read waits for a person, and one a home couldn’t read for the home', async () => {
  const { owner, relay, clock, settle, later } = await library();
  const reader = await Device.make({ now: clock, medium: authorityOnly(owner.medium as MemoryMedium), namespaces: ['notes'],
    homes: [{ endpoint: `${relay.base}/`, transport: relay.transport() }] });
  const real = glue.AccountEngine.prototype;
  const { begin_law_enact, begin_upkeep, left_behind_json, homes_behind } = real;
  // A library made by this build leaves nobody behind, so the engine's word on these two writes is set here.
  const judged = new WeakSet<glue.AccountAction>();
  const left: LeftBehind[] = [{ id: 'a'.repeat(64), label: 'Old phone', app: 'Notes', version: '1.0', lastMs: 5 }];
  let home: string | undefined, who = left, owners = 0;
  const open = owner.owner.sharedSecret.bind(owner.owner);
  try {
    await reader.session.restore();
    reader.session.stopSync();
    const ends = new Date(Math.floor((clock() + 3_600_000) / 1000) * 1000).toISOString().replace('.000Z', 'Z');
    await approveByCode(reader.session, owner.session, `{"expires":"${ends}","records":[{"access":"read","namespace":"notes"}]}`);
    await settle(owner);
    await owner.session.performAct('delay.set', { seconds: 3600, veto: { key: await keyIdOf(owner.owner) } });
    await owner.session.addController(await WebCryptoKeyProvider.generate(), 'Tablet', [glue.ControllerRole.Approve]);
    await settle(owner);
    later(3_700_000);
    const id = owner.session.notices.waiting[0]!.id;
    real.begin_law_enact = function (...args) { const action = begin_law_enact.apply(this, args); judged.add(action); return action; };
    real.begin_upkeep = function (...args) { const action = begin_upkeep.apply(this, args); if (action) judged.add(action); return action; };
    real.left_behind_json = function (action) { return judged.has(action) ? JSON.stringify(who) : left_behind_json.call(this, action); };
    real.homes_behind = function (action) { return judged.has(action) ? this.homes().filter(h => h.label === home) : homes_behind.call(this, action); };
    // The owner's key is asked for nothing in the background, however often it looks.
    owner.owner.sharedSecret = (...args) => { owners++; return open(...args); };
    const entries = (): number => owner.medium.listing().filter(e => e.path.startsWith('authority/')).length;
    const before = entries();
    const waits = async (): Promise<void> => {
      for (let n = 0; n < 2; n++) {
        equal((await owner.session.worker.recordDue()).notices.waiting.length, 1, 'it stays waiting');
        await settle(owner);
      }
      equal(entries(), before, 'the new key that is owed waits too');
      equal([owners, owner.session.lastError, owner.session.phase.kind].join(), '0,,ready', 'and nothing is wrong');
    };
    await waits();
    await expect(owner.session.enactChange(id)).rejects.toMatchObject({ code: 'leavesBehind', who: left });
    const attic = owner.session.homes[0]!.label;
    who = []; home = attic;
    owners = 0;
    await owner.session.refresh();
    await waits();
    await expect(owner.session.enactChange(id, { leaveBehind: left })).rejects.toMatchObject({ code: 'homeNeedsUpdate', home: attic });
    equal(owner.session.phase.kind, 'ready', 'the library stays open');
    home = undefined; who = left;
    await owner.session.enactChange(id, { leaveBehind: left });
    equal(owner.session.notices.waiting.length, 0, 'the person was shown who and went ahead');
    who = [];
    await settle(owner);
    equal(owner.session.lastError, undefined, 'without an error');
  } finally {
    Object.assign(real, { begin_law_enact, begin_upkeep, left_behind_json, homes_behind });
    owner.owner.sharedSecret = open; owner.close(); reader.close();
  }
}, 60_000);

test('a removal that waited takes in what the homes hold first, and stays waiting if the member wrote since', async () => {
  const { owner, relay, clock, settle, later } = await library();
  const phone = await Device.make({ now: clock, medium: authorityOnly(owner.medium as MemoryMedium), namespaces: ['notes'],
    homes: [{ endpoint: `${relay.base}/`, transport: relay.transport() }] });
  try {
    await phone.session.restore();
    phone.session.stopSync();
    await approveByCode(phone.session, owner.session, '{"records":[{"access":"write","namespace":"notes"}]}');
    await settle(owner); await settle(phone);
    await note(phone.session, 'early');
    await settle(phone); await settle(owner);
    await owner.session.performAct('delay.set', { seconds: 3600, veto: { key: await keyIdOf(owner.owner) } });
    const remove = () => owner.session.performAct('device.remove', { key: phone.session.memberId });
    await remove();
    equal(owner.session.notices.waiting[0]!.endsWriting, true, 'it ends the phone’s writing');
    await settle(owner); await settle(phone);
    // The home has this, and the owner’s device does not yet.
    await note(phone.session, 'late');
    await settle(phone);
    later(3_700_000);
    equal(await admitted(owner.session), 1, 'not seen yet');
    equal((await owner.session.worker.recordDue()).notices.waiting.length, 1, 'the removal would lose it');
    await owner.session.refresh();
    equal(await admitted(owner.session), 2, 'the owner has it now');
    await expect(owner.session.enactChange(owner.session.notices.waiting[0]!.id)).rejects.toMatchObject({ code: 'invalidCommand' });
    equal(owner.session.phase.kind, 'ready', 'a refusal is an answer, not a fault');
    equal(await admitted(owner.session), 2, 'still usable');
    // Made again with it, the removal takes effect by itself.
    await owner.session.cancelChanges();
    await settle(owner);
    await remove();
    await settle(owner);
    later(3_700_000);
    equal((await owner.session.worker.recordDue()).notices.waiting.length, 0, 'in force without a tap');
    await owner.session.refresh();
    equal(await admitted(owner.session), 2, 'with everything the phone wrote');
  } finally { owner.close(); phone.close(); }
}, 60_000);

test('every change that waited hears each home first, even one that ends nobody’s writing', async () => {
  const { owner, relay, clock, settle, later } = await library();
  const phone = await Device.make({ now: clock, medium: authorityOnly(owner.medium as MemoryMedium), namespaces: ['notes', 'tasks'],
    homes: [{ endpoint: `${relay.base}/`, transport: relay.transport() }] });
  const touch = relay.touch.bind(relay);
  try {
    await phone.session.restore();
    phone.session.stopSync();
    await approveByCode(phone.session, owner.session, '{"records":[{"access":"write","namespace":"notes"}]}');
    await settle(owner); await settle(phone);
    await owner.session.performAct('delay.set', { seconds: 3600, veto: { key: await keyIdOf(owner.owner) } });
    await owner.session.performAct('member.access', { member: phone.session.memberId, records: [{ namespace: 'tasks', access: 'read' }] });
    equal(owner.session.notices.waiting[0]!.endsWriting, false, 'nothing here says anyone’s writing ends');
    await settle(owner); await settle(phone);
    await note(phone.session, 'late');
    await settle(phone);
    later(3_700_000);
    // While the home can’t be heard, what someone wrote there can’t be ruled out: it waits.
    relay.touch = () => Promise.reject(new HomeTransportError('offline', 'no network'));
    equal((await owner.session.worker.recordDue()).notices.waiting.length, 1, 'it stays waiting');
    relay.touch = touch;
    later(3_700_000);
    equal((await owner.session.worker.recordDue()).notices.waiting.length, 0, 'in force once the home was heard');
    equal(await admitted(owner.session), 1, 'and what the phone wrote came in first');
  } finally { relay.touch = touch; owner.close(); phone.close(); }
}, 60_000);

test('the last playback position of a device that is removed reaches every other device', async () => {
  const podcasts = 'listening.podcasts';
  const { owner, relay, clock, settle } = await library({ namespaces: [podcasts] });
  const join = async (records: string): Promise<Device> => {
    const device = await Device.make({ now: clock, medium: authorityOnly(owner.medium as MemoryMedium), namespaces: [podcasts],
      homes: [{ endpoint: `${relay.base}/`, transport: relay.transport() }] });
    await device.session.restore();
    device.session.stopSync();
    await approveByCode(device.session, owner.session, `{"records":[{"access":"${records}","namespace":"${podcasts}"}]}`);
    await settle(owner); await settle(device);
    return device;
  };
  const phone = await join('write'), reader = await join('read');
  try {
    await settle(phone);
    // What a player saves while it plays: one slot, replaced each time.
    const { worker } = phone.session, engine = worker.engineForTests()!;
    const play = async (seconds: number): Promise<void> => {
      const live = engine.run(e => e.begin_live_write(podcasts, 'position', `{"id":"e1","show":"show","seconds":${seconds}.5}`, crypto.getRandomValues(new Uint8Array(32))));
      const signature = await phone.member.sign(live.step().body);
      await worker.persistStores(plain<{ stores: glue.Store[] }>(engine.run(e => e.finish_live_write(live, new glue.Signature(signature)))).stores);
      await phone.session.refresh();
      await settle(phone);
    };
    await play(10);
    await settle(owner);
    await play(25); // Only the home has this one.

    await owner.session.revoke(phone.session.memberId!);
    await settle(owner); await settle(reader); await settle(reader);
    equal(await admitted(reader.session, podcasts), 1, 'kept as a record, by a device that never saw the phone play');
    expect(reader.session.worker.view(podcasts)).toContain('25.5');
    expect(reader.session.worker.view(podcasts)).not.toContain('10.5');
    await settle(owner);
  } finally { owner.close(); phone.close(); reader.close(); }
}, 60_000);

test('a removal goes through as signed when the owner says so, whatever the member wrote since', async () => {
  const { owner, relay, clock, settle, later } = await library();
  const phone = await Device.make({ now: clock, medium: authorityOnly(owner.medium as MemoryMedium), namespaces: ['notes'],
    homes: [{ endpoint: `${relay.base}/`, transport: relay.transport() }] });
  try {
    await phone.session.restore();
    phone.session.stopSync();
    await approveByCode(phone.session, owner.session, '{"records":[{"access":"write","namespace":"notes"}]}');
    await settle(owner); await settle(phone);
    await owner.session.performAct('delay.set', { seconds: 3600, veto: { key: await keyIdOf(owner.owner) } });
    await owner.session.performAct('device.remove', { key: phone.session.memberId });
    await settle(owner); await settle(phone);
    await note(phone.session, 'late');
    await settle(phone);
    later(3_700_000);
    const id = owner.session.notices.waiting[0]!.id;
    await expect(owner.session.enactChange(id)).rejects.toThrow();
    await owner.session.enactChange(id, { asSigned: true });
    equal(owner.session.notices.waiting.length, 0, 'the removal is in force');
    await settle(owner);
    equal(await admitted(owner.session), 0, 'without what came late');
  } finally { owner.close(); phone.close(); }
}, 60_000);

test('a device key that comes in has its own lock from the same step, and one that only lets others in has none', async () => {
  for (const waits of [true, false]) {
    const { owner, settle, later } = await library();
    try {
      if (waits) await owner.session.performAct('delay.set', { seconds: 3600, veto: { key: await keyIdOf(owner.owner) } });
      const tablet = await WebCryptoKeyProvider.generate();
      await owner.session.addController(tablet, 'Tablet', [glue.ControllerRole.Approve, glue.ControllerRole.Control]);
      if (waits) {
        await settle(owner);
        later(3_700_000);
        await owner.session.worker.recordDue();
      }
      const own = async (key: WebCryptoKeyProvider): Promise<boolean> => {
        const id = await keyIdOf(key);
        const slots = plain<{ controllers: { id: string }[] }[]>(owner.session.worker.engineForTests()!.run(e => e.slots()));
        return slots.some(s => s.controllers.length === 1 && s.controllers[0]!.id === id);
      };
      equal(await own(tablet), true, 'the tablet opens the library alone');
      if (waits) continue;
      const approver = await WebCryptoKeyProvider.generate();
      await owner.session.addController(approver, 'Approver', [glue.ControllerRole.Approve]);
      equal(await own(approver), false, 'an approver opens nothing');
    } finally { owner.close(); }
  }
}, 60_000);

test('a key removed while changes wait takes its lock with it, by itself and at once', async () => {
  for (const waits of [true, false]) {
    const tablet = await WebCryptoKeyProvider.generate();
    const { owner, settle, later } = await library({ additional: [{ provider: tablet, label: 'Tablet' }] });
    try {
      if (waits) await owner.session.performAct('delay.set', { seconds: 3600, veto: { key: await keyIdOf(owner.owner) } });
      await owner.session.performAct('key.remove', { key: await keyIdOf(tablet) });
      equal(owner.session.notices.waiting.length, waits ? 1 : 0, 'the removal waits only under a delay');
      if (waits) {
        await settle(owner);
        later(3_700_000);
      }
      const after = await owner.session.worker.recordDue();
      equal(after.notices.waiting.length, 0, 'the removal is in force');
      equal(after.notices.vaultRetiring, false, 'the lock it opened is replaced');
      await owner.session.refresh();
      await note(owner.session, 'after');
      await settle(owner);
    } finally { owner.close(); }
  }
}, 60_000);

test('a passkey that stays confirms the new lock, and only when the person finishes the change', async () => {
  const tablet = await WebCryptoKeyProvider.generate(), passkey = await SoftPasskey.make();
  const additional: AdditionalController[] = [{ provider: tablet, label: 'Tablet' }, { provider: passkey, label: 'Passkey' }];
  const { owner, settle, later } = await library({ additional });
  try {
    await owner.session.performAct('delay.set', { seconds: 3600, veto: { key: await keyIdOf(owner.owner) } });
    await owner.session.performAct('key.remove', { key: await keyIdOf(tablet) });
    await settle(owner);
    later(3_700_000);
    // As after a relaunch: the session was not given the passkey.
    additional.length = 0;
    const asked = passkey.asked;
    equal((await owner.session.worker.recordDue()).notices.waiting.length, 1, 'nothing happens in the background');
    const change = owner.session.notices.waiting[0]!;
    equal(change.recorded, true, 'its date is exact');
    await expect(owner.session.enactChange(change.id)).rejects.toThrow('other passkeys');
    equal(passkey.asked, asked, 'nobody was asked');
    await owner.session.enactChange(change.id, { keeping: [passkey] });
    equal(owner.session.notices.waiting.length, 0, 'the removal is in force');
    equal(owner.session.notices.vaultRetiring, false, 'under a new lock');
    expect(passkey.asked).toBeGreaterThan(asked);
  } finally { owner.close(); }
}, 60_000);

test('a due change that the home refuses is sent once, and again when the person asks', async () => {
  let refusing = false, sent = 0, requests = 0;
  const { owner, settle, later } = await library({ through: home => ({ send: async (request, signal) => {
    requests++;
    if (!refusing || request.method !== 'POST' || !request.url.endsWith('/authority')) return home.send(request, signal);
    sent++;
    return { status: 422, headers: [], body: new TextEncoder().encode('{"result":"malformed"}') };
  } }) });
  try {
    await owner.session.performAct('delay.set', { seconds: 3600, veto: { key: await keyIdOf(owner.owner) } });
    await owner.session.addController(await WebCryptoKeyProvider.generate(), 'Tablet', [glue.ControllerRole.Approve]);
    await settle(owner);
    later(3_700_000);
    refusing = true;
    for (let n = 0; n < 3; n++) await owner.session.worker.recordDue();
    equal(sent, 1, 'signed and sent once');
    await owner.session.refresh();
    equal(owner.session.notices.heldOff, 'malformed', 'the person can see that the home refuses');
    equal(owner.session.notices.waiting.length, 1, 'it stays waiting');
    refusing = false;
    await owner.session.worker.recordDue();
    equal(owner.session.notices.waiting.length, 1, 'and is not tried by itself');
    await owner.session.retryHeldOff();
    await owner.session.worker.recordDue();
    await owner.session.refresh();
    equal(owner.session.notices.waiting.length, 0, 'the person asked, so it is in force');
    equal(owner.session.notices.heldOff, undefined, 'nothing is held off');
    // With nothing to try, asking starts nothing.
    const { scheduler, dueJob } = owner.session;
    const { syncJob } = owner.session as unknown as { syncJob: typeof dueJob };
    scheduler.resume(syncJob); scheduler.resume(dueJob);
    const before = requests;
    for (let n = 0; n < 3; n++) await owner.session.retryHeldOff();
    expect([syncJob.state, dueJob.state, requests]).toEqual(['idle', 'idle', before]);
  } finally { owner.close(); }
}, 60_000);

test('a due change this device cannot store stays waiting, and the person is told', async () => {
  const medium = new MemoryMedium();
  const { owner, settle, later } = await library({ medium });
  try {
    await owner.session.performAct('delay.set', { seconds: 3600, veto: { key: await keyIdOf(owner.owner) } });
    await owner.session.addController(await WebCryptoKeyProvider.generate(), 'Tablet', [glue.ControllerRole.Approve]);
    await settle(owner);
    later(3_700_000);
    medium.failNextWrite = new Error('the disk is full');
    // The session's own run, which nobody waits for.
    owner.session.scheduler.resume(owner.session.dueJob);
    owner.session.scheduler.run(owner.session.dueJob, 'foreground');
    for (let n = 0; n < 100 && owner.session.lastError === undefined; n++) await sleep(20);
    expect(owner.session.lastError).toContain('the disk is full');
    await owner.session.refresh();
    equal(owner.session.notices.waiting.length, 1, 'nothing was half done');
    // The home took the change before this device failed to store it.
    await settle(owner);
    equal(owner.session.notices.waiting.length, 0, 'the next sync brings it in');
    await owner.session.perform({ namespace: 'notes', kind: 'note.put', payloadJson: JSON.stringify({ id: 'a', text: 'a' }) }, owner.session.observedRevision);
    await settle(owner);
    equal(await admitted(owner.session), 1, 'and the library goes on');
  } finally { owner.close(); }
}, 60_000);
