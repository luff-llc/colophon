// A change of the library goes to its home before the device keeps it (spec §17.5 "Homes first"): one the home refuses is not
// kept, one whose answer is lost is, and one the home had after all is told when it comes back.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { ChangeRefused, HomeTransportError, init, MemoryMedium, WebCryptoKeyProvider } from '../src/session/index.js';
import { BunRelayHost } from './relay-bun.ts';
import { authorityOnly, settle, untilApproved } from './journey.ts';
import { admitted, approveByScan, assert, Device, equal, note, RelayHome } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });

test('a change the home refuses is not kept', async () => {
  let next: 'refused' | 'not now' | 'taken and refused' | 'taken and lost' | undefined;
  let now = Date.parse('2026-11-20T09:00:00Z');
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/first-${crypto.randomUUID().slice(0, 8)}`, () => now);
  const real = relay.transport();
  const transport: typeof real = { send: async (request, signal) => {
    const upload = request.method === 'POST' && request.url.endsWith('/authority') ? next : undefined;
    if (!upload) return real.send(request, signal);
    next = undefined;
    if (upload === 'not now') return { status: 403, headers: [{ name: 'Retry-After', value: '5' }], body: new TextEncoder().encode('{"result":"refused:conflict"}') };
    if (upload !== 'refused') equal((await real.send(request, signal)).status, 200, 'the home took it');
    if (upload === 'taken and lost') throw new HomeTransportError('offline', 'connection lost');
    return { status: 422, headers: [], body: new TextEncoder().encode('{"result":"malformed"}') };
  } };
  const device = await Device.make({ now: () => now, homes: [{ endpoint: `${relay.base}/`, transport,
    request: async (account: string) => { await relay.start(account, []); return relay.memberRequest(account); } }] });
  const { session } = device;
  const settled = async (): Promise<void> => {
    for (let n = 0; n < 8; n++) {
      now += 1000;
      const ok = await session.syncNow();
      await relay.tick();
      if (ok && session.phase.kind === 'ready' && session.homeIssues.length === 0 && session.homeFaults.length === 0) return;
    }
    throw new Error(`did not settle: ${device.describe()}`);
  };
  const history = (): string[] => (device.medium as MemoryMedium).listing().map(e => e.path).filter(p => p.startsWith('authority/')).sort();
  const add = (name: string) => session.performAct('agent.add', { name, holder: { key: [...new TextEncoder().encode(name)].map(b => b.toString(16)).join('').padEnd(32, '0') }, scope: { notes: 'read' }, expires: 4102444800, sessions: false });
  const refused = async (name: string): Promise<void> => {
    const error = await add(name).then(() => undefined, (e: unknown) => e);
    expect(error).toBeInstanceOf(ChangeRefused);
    equal((error as ChangeRefused).refusal, 'malformed', 'the home’s code');
  };
  try {
    await session.create();
    session.stopSync();
    await settled();

    const before = history();
    next = 'refused';
    await refused('one');
    expect(history()).toEqual(before);
    await add('one');
    await settled();

    // Also right after another change, before the next sync.
    await add('first of two');
    const between = history();
    next = 'refused';
    await refused('second of two');
    expect(history()).toEqual(between);
    await settled();

    // The home is asked again when it said, and the wait reads as it does where a sync is told to wait.
    next = 'not now';
    const error = await add('waits').then(() => undefined, (e: unknown) => e);
    equal((error as ChangeRefused).refusal, 'refused:conflict', 'the home’s code');
    equal(await session.syncNow(), false, 'it waits');
    equal(session.state.syncState.kind, 'offline', 'as a sync says');
    expect(session.homeIssues).toEqual([{ home: relay.id, problem: { kind: 'remoteCallRefused', code: 'refused:conflict', retryAfterSeconds: 5 } }]);
    now += 5_001;
    await settled();

    next = 'taken and lost';
    await add('two');
    await settled();

    // The sync took the home further than the last answer to an offer did: the next change is still offered first.
    const then = history();
    next = 'taken and refused';
    await refused('three');
    expect(history()).toEqual(then);
    await settled();
    const told = session.notices.madeAfterAll;
    equal(told.length, 1, 'the change that was made after all is told');
    expect(told[0]!.text).toContain("changed the library's rules");
    await session.answerCameSecond(told.map(c => c.id));
    const listed = (device.medium as MemoryMedium).listing().length;
    await session.writeAgain();
    equal((device.medium as MemoryMedium).listing().length, listed, 'nothing waits, so nothing is written again');
    expect(session.notices.madeAfterAll).toEqual([]);
  } finally { device.close(); }
}, 60_000);

test('a change that came second is told, and what was written since waits for the answer', async () => {
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/second-${crypto.randomUUID().slice(0, 8)}`);
  let cut = false;
  const real = relay.transport();
  const transport: typeof real = { send: async (request, signal) => {
    if (cut && request.method === 'POST') throw new HomeTransportError('offline', 'connection lost');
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
    const secondOwner = await WebCryptoKeyProvider.generate();
    const first = await device({ additional: [{ provider: secondOwner, label: 'Second owner key' }], homes: [{ endpoint: `${relay.base}/`, transport,
      request: async (account: string) => { await relay.start(account, []); return relay.memberRequest(account); } }] });
    await first.session.create();
    first.session.stopSync();
    await settled(first);
    const join = async (owner?: WebCryptoKeyProvider): Promise<Device> => {
      const joined = await device({ ...(owner ? { owner } : {}), medium: authorityOnly(first.medium as MemoryMedium), homes: [{ endpoint: `${relay.base}/`, transport: real }] });
      await joined.session.restore();
      joined.session.stopSync();
      await approveByScan(joined.session, first.session);
      await settled(first);
      await untilApproved(joined);
      await settled(joined);
      return joined;
    };
    const second = await join(secondOwner), third = await join(), fourth = await join();
    await settled(second);
    const one = third.session.memberId!;

    cut = true;
    await first.session.revoke(one);
    await note(first.session, 'under the first key');
    await second.session.revoke(fourth.session.memberId!);
    await settled(second);
    cut = false;
    await settled(first);
    const told = first.session.notices.cameSecond!;
    equal(told.changes.length, 1, 'the change that did not happen');
    equal(Number(told.waiting), 1, 'what was written since waits');
    expect(told.stillIn).toEqual([one]);
    await first.session.answerCameSecond(told.changes.map(c => c.id));
    equal(first.session.notices.cameSecond!.changes.length, 0, 'answered');
    await first.session.writeAgain();
    equal(first.session.notices.cameSecond, undefined, 'and written again');
    await settled(first); await settled(second);
    for (const d of [first, second]) equal(await admitted(d.session), 1, 'both read it');
  } finally { for (const d of devices) d.close(); }
}, 120_000);

test('a home shuts out a removed device as soon as its owner removes it', async () => {
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/first-${crypto.randomUUID().slice(0, 8)}`);
  const first = await Device.make({ homes: [{ endpoint: `${relay.base}/`, transport: relay.transport(),
    request: async (account: string) => { await relay.start(account, []); return relay.memberRequest(account); } }] });
  await first.session.create();
  first.session.stopSync();
  assert(await settle(first), () => first.describe());
  const second = await Device.make({ medium: authorityOnly(first.medium as MemoryMedium), homes: [{ endpoint: `${relay.base}/`, transport: relay.transport() }] });
  try {
    await second.session.restore();
    second.session.stopSync();
    await approveByScan(second.session, first.session);
    assert(await settle(first), () => first.describe());
    await untilApproved(second);
    await first.session.revoke(second.session.memberId!);
    // The owner's device has not synced since.
    await second.session.syncNow();
    equal(second.session.state.syncState.kind, 'unauthorized', second.describe());
  } finally { first.close(); second.close(); }
}, 60_000);
