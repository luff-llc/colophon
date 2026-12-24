// Changes that wait out the library's delay: when one takes effect it leaves nothing owed (the reader has the keys, the
// lock a removed key opened is replaced), and a device that can't store it says so.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { glue, init, keyIdOf, MemoryMedium, WebCryptoKeyProvider } from '../src/session/index.js';
import { authorityOnly } from './journey.ts';
import { BunRelayHost } from './relay-bun.ts';
import { admitted, approveByCode, Device, equal, note, RelayHome } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });

/** One owner device with a home on a clock the test moves, whose changes wait an hour. */
async function library(more: { medium?: MemoryMedium; tablet?: WebCryptoKeyProvider } = {}) {
  let now = Date.parse('2026-11-20T09:00:00Z');
  const clock = (): number => now;
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/waiting-${crypto.randomUUID().slice(0, 8)}`, clock);
  const homes = [{ endpoint: `${relay.base}/`, transport: relay.transport(),
    request: async (account: string) => { await relay.start(account, []); return relay.memberRequest(account); } }];
  const owner = await Device.make({ now: clock, namespaces: ['notes', 'tasks'], homes, medium: more.medium,
    additional: more.tablet ? [{ provider: more.tablet, label: 'Tablet' }] : [] });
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

test('a key removed while changes wait takes its lock with it, by itself and at once', async () => {
  for (const waits of [true, false]) {
    const tablet = await WebCryptoKeyProvider.generate();
    const { owner, settle, later } = await library({ tablet });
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

test('a due change this device cannot store stays waiting, and the person is told', async () => {
  const medium = new MemoryMedium();
  const { owner, settle, later } = await library({ medium });
  try {
    await owner.session.performAct('delay.set', { seconds: 3600, veto: { key: await keyIdOf(owner.owner) } });
    await owner.session.addController(await WebCryptoKeyProvider.generate(), 'Tablet', [glue.ControllerRole.Approve]);
    await settle(owner);
    later(3_700_000);
    medium.failNextWrite = new Error('the disk is full');
    await expect(owner.session.worker.recordDue()).rejects.toThrow('the disk is full');
    await owner.session.refresh();
    equal(owner.session.notices.waiting.length, 1, 'nothing was half done');
    equal((await owner.session.worker.recordDue()).notices.waiting.length, 0, 'the next pass finishes it');
  } finally { owner.close(); }
}, 60_000);
