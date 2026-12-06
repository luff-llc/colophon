import { expect, test } from 'bun:test';
import { init, MemoryMedium, type ColophonSession } from '../src/session/index.js';
import { authorityOnly, settle, untilApproved } from '../test05/journey.js';
import { BunRelayHost } from '../test05/relay-bun.js';
import { approveByScan, assert, Device, RelayHome } from '../test05/support.js';

test('both members see which concurrent transition their kind fold dropped', async () => {
  BunRelayHost.module();
  await init();
  const host = new BunRelayHost();
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/kind-race-${crypto.randomUUID()}`);
  const upstream = relay.transport();
  let advertise = true;
  let uploads = 0;
  const home = { endpoint: `${relay.base}/`, transport: {
    async send(...args: Parameters<typeof upstream.send>) {
      if (args[0].method === 'POST' && /\/authority(?:\/v2)?$/.test(args[0].url)) uploads++;
      const answer = await upstream.send(...args);
      if (!advertise) answer.headers = answer.headers.filter(header => header.name.toLowerCase() !== 'colophon-authority');
      return answer;
    },
  } };
  const devices: Device[] = [];
  const write = async (session: ColophonSession, status: string) => {
    const receipt = await session.perform({ namespace: 'work', kind: 'task', payloadJson: JSON.stringify({ id: 'x', status }) }, session.observedRevision);
    assert(receipt.kind === 'saved', 'the transition was signed and saved');
    expect(receipt.operationId).not.toBe('');
    return receipt.operationId;
  };
  const read = async (session: ColophonSession) => {
    return JSON.parse(await session.query('work', 'get', '{"kind":"task","id":"x"}'));
  };
  try {
    const owner = await Device.make({ history: 'public', homes: [{ ...home, request: async account => {
      await relay.start(account, []);
      return relay.memberRequest(account);
    } }] });
    devices.push(owner);
    await owner.session.create();
    owner.session.stopSync();
    const declaration = [{ namespace: 'work', kinds: [{
      name: 'task', version: 2, merge: 'fields', fields: { status: { type: 'string' } }, required: ['status'], maxBytes: 120,
      rules: { transitions: { status: { '': ['open'], open: ['done', 'cancelled'] } } },
    }] }];
    assert(await settle(owner), () => owner.describe());
    const uploadsBefore = uploads;
    let signatures = 0;
    const sign = owner.owner.sign;
    owner.owner.sign = (...args) => { signatures++; return sign.apply(owner.owner, args); };
    advertise = false;
    try {
      await expect(owner.session.addNamespaces(declaration)).rejects.toThrow('No authority entry was signed or sent.');
      expect(signatures).toBe(0);
      expect(uploads).toBe(uploadsBefore);
    } finally { owner.owner.sign = sign; }
    advertise = true;
    await owner.session.addNamespaces(declaration);
    advertise = false;
    expect(await owner.session.syncNow()).toBe(false);
    const state = owner.session.state.syncState;
    assert(state.kind === 'error', () => owner.describe());
    expect(state.reason).toContain(`Home ${relay.base} does not support Colophon kind documents v2`);
    expect(uploads).toBe(uploadsBefore);
    advertise = true;
    assert(await settle(owner), () => owner.describe());

    const joinWriter = async () => {
      const writer = await Device.make({ namespaces: ['work'], medium: authorityOnly(owner.medium as MemoryMedium), homes: [home] });
      devices.push(writer);
      await writer.session.restore();
      writer.session.stopSync();
      await approveByScan(writer.session, owner.session);
      assert(await settle(owner), () => owner.describe());
      await untilApproved(writer);
      return writer;
    };
    const a = await joinWriter();
    const b = await joinWriter();
    await write(a.session, 'open');
    assert(await settle(a), () => a.describe());
    assert(await settle(b), () => b.describe());
    for (const { session } of [a, b]) {
      expect(await read(session)).toMatchObject({ value: { status: 'open' } });
      expect(await session.invalidOperations('work')).toEqual([]);
    }

    // There is no exchange between the writes, so each author signs from the same state.
    const operationA = await write(a.session, 'done');
    const operationB = await write(b.session, 'cancelled');
    const memberA = a.session.memberId;
    const memberB = b.session.memberId;
    assert(memberA && memberB && memberA !== memberB, 'the writers are distinct members');
    assert(await settle(a), () => a.describe());
    assert(await settle(b), () => b.describe());
    assert(await settle(a), () => a.describe());

    const aWins = memberA < memberB;
    for (const { session } of [a, b]) {
      expect(await session.invalidOperations('work')).toEqual([{
        operation: aWins ? operationB : operationA,
        record: 'x',
        author: aWins ? memberB : memberA,
        kind: 'task',
        reason: { code: 'rule', detail: 'transitions: status' },
      }]);
      expect(await read(session)).toMatchObject({
        value: { status: aWins ? 'done' : 'cancelled' },
        updated: { operation: aWins ? operationA : operationB },
      });
    }
  } finally {
    for (const device of devices) device.close();
    await host.stopAll();
  }
}, 60_000);
