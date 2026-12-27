// What `LibraryFlow` does when a change would leave someone behind: nothing is signed before the person was shown who, the
// same change runs again when they go ahead, and it is dropped when they don't.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { glue, init, keyIdOf, type LeftBehind, type LibraryFlow, type MemoryMedium, WebCryptoKeyProvider } from '../src/session/index.js';
import { DAY, flowLibrary } from './flow-library.ts';
import { authorityOnly } from './journey.ts';
import { BunRelayHost } from './relay-bun.ts';
import { Device, SoftPasskey } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });
// A library made by this build leaves nobody behind, so the engine's word on every change is set here.
const OLD: LeftBehind = { id: 'a'.repeat(64), label: 'Old phone', app: 'Notes', version: '1.0', lastMs: null };
const OTHER: LeftBehind = { ...OLD, id: 'b'.repeat(64), label: 'Old tablet' };
let who: LeftBehind[] = [];
const engine = glue.AccountEngine.prototype, SIGNS = ['begin_law', 'begin_law_with_homes', 'begin_law_enact', 'begin_approve', 'begin_add_slot_with_signers'] as const;
const real = new Map<string, unknown>();
beforeAll(() => {
  const judged = new WeakSet<object>(), all = engine as unknown as Record<string, (...args: unknown[]) => unknown>;
  for (const name of [...SIGNS, 'left_behind_json']) real.set(name, all[name]);
  for (const name of SIGNS) {
    const own = all[name]!;
    all[name] = function (...args) { const action = own.apply(this, args); judged.add(action as object); return action; };
  }
  const own = all.left_behind_json!;
  all.left_behind_json = function (action) { return who.length > 0 && judged.has(action as object) ? JSON.stringify(who) : own.call(this, action); };
});
afterAll(() => { for (const [name, own] of real) Object.assign(engine, { [name]: own }); });

const asks = (flow: LibraryFlow): void => { expect(flow.state.leavingBehind).toEqual(who); };
const answered = (flow: LibraryFlow): void => { expect([flow.state.leavingBehind, flow.state.notice]).toEqual([undefined, undefined]); };

test('more access, a new passkey and stopping what waits each ask first', async () => {
  const { owner, clock, settle, slow, join, flowOf } = await flowLibrary(host);
  const passkey = await SoftPasskey.make(), flow = await flowOf(owner, [passkey]);
  const app = await join('Sepia', { memberKind: glue.AccountMemberKind.App, terms: { expires: new Date(clock() + DAY).toISOString().replace(/\.\d+Z$/, 'Z') } });
  const row = () => flow.access.rows.find(r => r.name === 'Sepia')!;
  who = [OLD];
  await flow.access.change((await flow.access.review(row()))!, { reads: ['tasks'] });
  asks(flow);
  expect(row().reads).toEqual(['notes']);
  expect(flow.words.leavingBehind(who).title).toBe('Leave “Old phone” behind?');
  expect(flow.words.leavingBehind(who).lines).toContain('“Old phone”, Notes 1.0');
  // The person keeps everyone: going ahead later does nothing.
  flow.keepEveryone();
  await flow.continueLeavingBehind();
  expect(row().reads).toEqual(['notes']);

  await flow.access.change((await flow.access.review(row()))!, { reads: ['tasks'] });
  // Someone else turned up meanwhile: the yes was not about them.
  who = [OLD, OTHER];
  await flow.continueLeavingBehind();
  asks(flow);
  expect(row().reads).toEqual(['notes']);
  await flow.continueLeavingBehind();
  answered(flow);
  expect([...row().reads].sort()).toEqual(['notes', 'tasks']);
  // A new end is asked about too, and the call that asked says that nothing was signed.
  const ends = row().endsMs;
  expect(await flow.access.giveAgain((await flow.access.review(row()))!, clock() + 3 * DAY)).toBe('reviewAgain');
  asks(flow);
  expect(row().endsMs).toBe(ends);
  await flow.continueLeavingBehind();
  answered(flow);
  expect(row().endsMs).toBeGreaterThan(ends!);

  await expect(owner.session.appointKey(passkey, 'Passkey')).rejects.toMatchObject({ code: 'leavesBehind', who });
  const id = await keyIdOf(passkey), isKey = () => owner.session.libraryKeys.some(k => k.id === id);
  expect(isKey()).toBe(false);
  expect(await owner.session.appointKey(passkey, 'Passkey', undefined, { leaveBehind: who })).toEqual({ done: true });
  expect(isKey()).toBe(true);
  who = [];
  await settle(owner);
  await slow();
  who = [OLD];
  await flow.keys.remove(id);
  asks(flow);
  expect(owner.session.notices.waiting).toEqual([]);
  await flow.continueLeavingBehind();
  expect(flow.state.notice?.kind).toBe('keyRemovalWaiting');
  await flow.keys.stop(flow.keys.waiting);
  asks(flow);
  expect(owner.session.notices.waiting.length).toBe(1);
  await flow.continueLeavingBehind();
  answered(flow);
  expect(owner.session.notices.waiting).toEqual([]);
  who = [];
  owner.close(); app.close();
}, 90_000);

test('a device and its key are two changes: going ahead with the second does not repeat the first', async () => {
  const { owner, settle, join, flowOf } = await flowLibrary(host);
  const flow = await flowOf(owner), phoneKey = await WebCryptoKeyProvider.generate(), id = await keyIdOf(phoneKey);
  const phone = await join('Phone', { owner: phoneKey, services: [{ audience: 'https://jobs.example.com', purposes: ['*'] }] });
  await owner.session.addController(phoneKey, 'Phone', [glue.ControllerRole.Approve, glue.ControllerRole.Control]);
  await settle(owner);
  const row = () => flow.devices.rows.find(d => d.name === 'Phone');
  expect(row()!.keyId).toBe(id);
  who = [OLD];
  await flow.devices.remove(row()!);
  asks(flow);
  expect(row()).toBeDefined();
  // The first change goes ahead; by the second, someone else turned up.
  const revoke = owner.session.revoke.bind(owner.session);
  let revoked = 0;
  owner.session.revoke = async (...args) => { await revoke(...args); revoked++; who = [OTHER]; };
  await flow.continueLeavingBehind();
  asks(flow);
  expect(row()).toBeUndefined();
  expect(flow.state.notice).toMatchObject({ kind: 'deviceKeyStays', key: { id } });
  await flow.continueLeavingBehind();
  answered(flow);
  expect(revoked).toBe(1);
  expect(owner.session.libraryKeys.some(k => k.id === id)).toBe(false);
  who = [];
  owner.close(); phone.close();
}, 90_000);

test('a request that was compared is let in when the person goes ahead, without comparing it again', async () => {
  const { owner, homes, clock, flowOf } = await flowLibrary(host);
  const flow = await flowOf(owner);
  const tablet = await Device.make({ now: clock, homes, label: 'Tablet', medium: authorityOnly(owner.medium as MemoryMedium), namespaces: ['notes'], memberKind: glue.AccountMemberKind.Device });
  const raw = await tablet.session.exportRequest();
  const read = await flow.letIn.read(new TextDecoder().decode(raw), 'relayed');
  const asking = await flow.letIn.confirm(read!);
  who = [OLD];
  expect(await flow.letIn.allow(asking!)).toBe(false);
  asks(flow);
  const isIn = () => owner.session.members.some(m => m.id === asking!.id);
  expect(isIn()).toBe(false);
  await flow.continueLeavingBehind();
  answered(flow);
  expect(isIn()).toBe(true);
  who = [];
  owner.close(); tablet.close();
}, 60_000);
