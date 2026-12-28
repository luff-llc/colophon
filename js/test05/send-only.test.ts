// `sendOnly`: one exchange with the real relay that sends the records it is given and nothing else, and says what became
// of each. Every library here is made up.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { HomeTransportError, init, SessionError, type ColophonSession, type HomeAnswer, type MemoryMedium, type RecordSend, type SendOnlyResult } from '../src/session/index.js';
import { authorityOnly, settle, untilApproved } from './journey.ts';
import { BunRelayHost } from './relay-bun.ts';
import { admitted, approveByScan, assert, Device, RelayHome } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });

const saved = async (session: ColophonSession, namespace: string, id: string): Promise<string> => {
  const receipt = await session.perform({ namespace, kind: `${namespace.slice(0, -1)}.put`, payloadJson: JSON.stringify({ id, text: id }) }, session.observedRevision);
  assert(receipt.kind === 'saved', 'the record is kept here');
  return receipt.operationId;
};
const only = (result: SendOnlyResult): RecordSend[] => { expect(result.homes.length).toEqual(1); return result.homes[0]!.records; };
const states = (result: SendOnlyResult): Record<string, string> => Object.fromEntries(only(result).map(r => [r.id, r.state]));

test('one exchange sends the records it is given and says what became of each', async () => {
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/only-${crypto.randomUUID().slice(0, 8)}`);
  const real = relay.transport();
  /** What was sent to be kept, since it was last emptied. */
  let sent: string[] = [];
  let answer: ((path: string) => HomeAnswer | 'lost' | undefined) | undefined;
  const transport: typeof real = { send: async (request, signal) => {
    if (request.method === 'GET') return real.send(request, signal);
    const path = request.url.slice(relay.base.length);
    sent.push(`${request.method} ${path}`);
    const instead = answer?.(path);
    if (instead && instead !== 'lost') return instead;
    const real_ = await real.send(request, signal);
    if (instead === 'lost') throw new HomeTransportError('offline', 'connection lost');
    return real_;
  } };
  const devices: Device[] = [];
  const device = async (more: Parameters<typeof Device.make>[0]): Promise<Device> => { const d = await Device.make({ namespaces: ['notes', 'tasks'], ...more }); devices.push(d); return d; };
  try {
    const first = await device({ homes: [{ endpoint: `${relay.base}/`, transport,
      request: async (account: string) => { await relay.start(account, []); return relay.memberRequest(account); } }] });
    const { session } = first;
    await session.create();
    await expect(session.sendOnly(['x'])).rejects.toBeInstanceOf(SessionError); // The background exchange runs.
    session.stopSync();
    assert(await settle(first), () => first.describe());
    const second = await device({ medium: authorityOnly(first.medium as MemoryMedium), homes: [{ endpoint: `${relay.base}/`, transport: real }] });
    await second.session.restore();
    second.session.stopSync();
    await approveByScan(second.session, session);
    assert(await settle(first), () => first.describe());
    await untilApproved(second);
    assert(await settle(second), () => second.describe());
    const seen = async (): Promise<[number, number]> => { await second.session.syncNow(); return [await admitted(second.session, 'notes'), await admitted(second.session, 'tasks')]; };
    expect(await seen()).toEqual([0, 0]);

    const a = await saved(session, 'notes', 'a'), b = await saved(session, 'tasks', 'b'), c = await saved(session, 'notes', 'c');

    // The later note alone: it says which one it can't go without, and nothing is sent.
    sent = [];
    expect(only(await session.sendOnly([c]))).toEqual([{ id: c, state: 'notSent', code: 'earlier', needs: [a], names: [] }]);
    expect(sent).toEqual([]);

    // The earlier note alone. The other two stay, and a second time there is nothing to send.
    const result = await session.sendOnly([a]);
    expect(result.ended).toBeUndefined();
    expect(result.homes[0]).toEqual({ home: relay.id, records: [{ id: a, state: 'sent', needs: [], names: [] }], problems: [], faults: [] });
    expect(sent.length).toEqual(1);
    expect(sent[0]).toContain(a);
    expect(states(await session.sendOnly([a]))).toEqual({ [a]: 'alreadyThere' });
    expect(sent.length).toEqual(1);
    expect(await seen()).toEqual([1, 0]);

    // The home has no room now: what it said is told, and a later call within its wait asks nothing.
    answer = () => ({ status: 429, headers: [{ name: 'Retry-After', value: '1' }], body: new TextEncoder().encode('{"result":"refused:overQuota"}') });
    const full = await session.sendOnly([b, c]);
    const refused = only(full).filter(r => r.state === 'refused');
    expect(refused.length).toEqual(1);
    expect(refused[0]).toMatchObject({ code: 'refused:overQuota', retryAfterSeconds: 1 });
    expect(only(full).filter(r => r.state === 'waiting').length).toEqual(1);
    expect(full.homes[0]!.problems).toEqual([{ kind: 'remoteCallRefused', code: 'refused:overQuota', retryAfterSeconds: 1 }]);
    expect(sent.length).toEqual(2);
    expect(states(await session.sendOnly([b, c]))).toEqual({ [b]: 'waiting', [c]: 'waiting' });
    expect(sent.length).toEqual(2);
    // That holds back the lists alone. An ordinary exchange asks the home, and goes on past each refusal.
    sent = [];
    await session.syncNow();
    expect([b, c].every(id => sent.some(s => s.includes(id)))).toBe(true);
    sent = sent.slice(0, 2);
    await Bun.sleep(1_100);

    // The home took it and its answer is lost: that is not called sent or refused, and the next call finds out.
    answer = () => 'lost';
    const lost = await session.sendOnly([b]);
    expect(states(lost)).toEqual({ [b]: 'noAnswer' });
    expect(lost.ended).toBeDefined();
    answer = undefined;
    expect(states(await session.sendOnly([b]))).toEqual({ [b]: 'alreadyThere' });
    expect(sent.length).toEqual(3);
    expect(await seen()).toEqual([1, 1]);

    // A list this device can't have written is refused before anything is asked.
    await expect(session.sendOnly([])).rejects.toBeDefined();
    await expect(session.sendOnly([a, a])).rejects.toBeDefined();
    await expect(session.sendOnly(['0'.repeat(32)])).rejects.toBeDefined();

    // An ordinary exchange afterwards sends what stayed.
    sent = [];
    assert(await settle(first), () => first.describe());
    expect(sent.filter(s => s.includes(c)).length).toEqual(1);
    expect(await seen()).toEqual([2, 1]);
  } finally { for (const d of devices) d.close(); }
}, 60_000);
