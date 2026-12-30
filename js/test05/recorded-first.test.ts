// A key whose access has an end changes the library only once a home recorded the change (spec §17.5 "Homes first"): the app
// waits for that, says so when it fails, and keeps what was recorded.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { ChangeRefused, HomeTransportError, init, keyIdOf, MemoryMedium, WebCryptoKeyProvider } from '../src/session/index.js';
import { BunRelayHost } from './relay-bun.ts';
import { authorityOnly, settle, untilApproved } from './journey.ts';
import { approveByScan, assert, Device, equal, RelayHome } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });

test('a key with an end lets an agent in only once the home recorded it', async () => {
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/recorded-${crypto.randomUUID().slice(0, 8)}`);
  const real = relay.transport();
  let next: 'refused' | 'offline' | 'busy' | undefined, uploads = 0, sender: Device | undefined;
  const noted: number[] = [];
  const transport: typeof real = { send: async (request, signal) => {
    if (request.method === 'POST' && request.url.endsWith('/authority')) {
      uploads++;
      // What is on its way is remembered before it goes, for an app that stops here.
      if (sender) noted.push((sender.session.worker as any).journal.refused.length);
      const now = next;
      next = undefined;
      if (now === 'offline') throw new HomeTransportError('offline', 'connection lost');
      if (now === 'busy') return { status: 503, headers: [{ name: 'Retry-After', value: '60' }], body: new Uint8Array() };
      if (now === 'refused') return { status: 422, headers: [], body: new TextEncoder().encode('{"result":"malformed"}') };
    }
    return real.send(request, signal);
  } };
  const devices: Device[] = [];
  const device = async (more: Parameters<typeof Device.make>[0]): Promise<Device> => {
    const made = await Device.make(more);
    devices.push(made);
    return made;
  };
  const settled = async (d: Device): Promise<void> => assert(await settle(d), () => d.describe());
  try {
    const approver = await WebCryptoKeyProvider.generate(), id = await keyIdOf(approver);
    const first = await device({ additional: [{ provider: approver, label: 'Approver' }], homes: [{ endpoint: `${relay.base}/`, transport: real,
      request: async (account: string) => { await relay.start(account, []); return relay.memberRequest(account); } }] });
    await first.session.create();
    first.session.stopSync();
    await settled(first);
    const second = await device({ owner: approver, medium: authorityOnly(first.medium as MemoryMedium), homes: [{ endpoint: `${relay.base}/`, transport }] });
    await second.session.restore();
    second.session.stopSync();
    await approveByScan(second.session, first.session);
    await settled(first);
    await untilApproved(second);
    await settled(second);
    // From now on the second key alone may only let others in, for a service, for a day.
    const service = { audience: 'https://deploy.example', purposes: ['deploy'] };
    await first.session.performAct('approver.add', { key: id, services: { [service.audience]: service.purposes }, expires: Math.floor(Date.now() / 1000) + 86_400 });
    const worker = first.session.worker as any;
    await worker.withOwner(undefined, async (engine: any, custody: unknown, own: string, waiting: AbortSignal) => {
      const law = JSON.parse(engine.run((e: any) => e.law_show_json())).law;
      law.amend = { key: own };
      law.sensitive = { either: [{ key: own }, { both: [{ key: own }, { key: id }] }] };
      await worker.byLaw(engine, custody, own, JSON.stringify({ operation: 'amend', law }), waiting);
    });
    await settled(first);
    await settled(second);

    const agent = await device({ services: [service], medium: authorityOnly(first.medium as MemoryMedium), homes: [] });
    await agent.session.restore();
    agent.session.stopSync();
    const letIn = () => approveByScan(agent.session, second.session, JSON.stringify({ services: [service], expires: new Date(Date.now() + 3_600_000).toISOString().replace(/\.\d+Z/, 'Z') }));
    const isIn = (d: Device): boolean => d.session.members.some(m => m.id === agent.session.memberId);
    const kept = (): string[] => (second.medium as MemoryMedium).listing().map(e => e.path).filter(p => p.startsWith('authority/'));
    const before = kept();
    // Copies a change relies on are stored before the home is asked, whatever it answers.
    const ownWorker = second.session.worker as any, record = ownWorker.recordAtHome.bind(ownWorker);
    const copy = { path: 'ops/copy/1.json', bytes: new TextEncoder().encode('{}') };
    ownWorker.recordAtHome = (owner: unknown, stores: unknown[]) => record(owner, [...stores, copy]);
    for (const [how, why] of [['offline', 'noAnswer'], ['refused', 'malformed']] as const) {
      next = how;
      const error = await letIn().then(() => undefined, (e: unknown) => e);
      expect(error).toBeInstanceOf(ChangeRefused);
      equal((error as ChangeRefused).refusal, why, how);
      assert(!isIn(second), 'nobody was let in');
      expect(kept()).toEqual(before);
      assert((second.medium as MemoryMedium).listing().some(e => e.path === copy.path), 'the copy is stored all the same');
    }
    ownWorker.recordAtHome = record;
    (second.medium as any).remove?.([copy.path]);
    // A home that asks to wait isn't asked again meanwhile, and what was never sent isn't noted.
    next = 'busy';
    await letIn().catch(() => undefined);
    const [sent, open] = [uploads, ownWorker.journal.refused.length];
    const unsent = await letIn().then(() => undefined, (e: unknown) => e);
    equal((unsent as ChangeRefused).refusal, 'notSent', 'not sent');
    expect([uploads, ownWorker.journal.refused.length]).toEqual([sent, open]);
    ownWorker.retry.clear();
    sender = second;
    const left = (second.session.worker as any).journal.refused.length;
    const asked = uploads;
    await letIn();
    equal(uploads, asked + 1, 'the home was asked once');
    expect(noted).toEqual([left + 1]);
    equal((second.session.worker as any).journal.refused.length, left, 'and forgotten once it is stored');
    assert(isIn(second), 'the agent is in');
    equal(kept().length, before.length + 1, 'and the change is kept');
    await settled(first);
    assert(isIn(first), 'as the other device hears');
  } finally { for (const d of devices) d.close(); }
}, 60_000);
