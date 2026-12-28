// A library over the real relay, on a clock the test moves, whose home records what it takes at once (as one with its own
// timer does a moment later), for tests of what a person does with it (`LibraryFlow`).
import { type AsyncKeyProvider, glue, type HomeTransport, HomeTransportError, KeyCustodyError, keyIdOf, LibraryFlow, type MemoryMedium, plain, type RequestInfo, type ServiceTerms } from '../src/session/index.js';
import { descriptorView, keyDescriptorOf } from '../src/session/keys.js';
import { authorityOnly } from './journey.ts';
import { approveByScan, Device, RelayHome, type RelayHost, SoftPasskey } from './support.ts';

export const HOUR = 3_600_000, DAY = 24 * HOUR;

/** Makes `key` a key of the library that names `device` as its holder, as Make This Device a Key does on a phone. */
export async function addHeldKey(owner: Device, device: Device, key: AsyncKeyProvider, label: string): Promise<void> {
  const account = owner.session.libraryId!;
  const offered = glue.account_controller_json(new glue.ControllerSpec(descriptorView(await keyDescriptorOf(key)), label, [glue.ControllerRole.Approve, glue.ControllerRole.Control], false, device.session.memberId, []));
  const proof = new glue.Signature(await key.sign(glue.account_new_key_statement(account, offered)), undefined, undefined);
  await owner.session.performAct('device.add', { key: JSON.parse(glue.account_proven_key_json(account, offered, proof)) as unknown, standing: 'owner' });
}

export async function flowLibrary(host: RelayHost, namespaces: string[] = ['notes', 'tasks']) {
  let now = Date.parse('2026-12-01T09:00:00Z');
  const clock = (): number => now, state = { refusing: false, offline: false, /** The home answers, and nothing sent gets there. */ cut: false };
  const relay = await RelayHome.make(host, `https://home.test/v1/accounts/flow-${crypto.randomUUID().slice(0, 8)}`, clock);
  const transport: HomeTransport = { send: async (request, signal) => {
    if (state.offline) throw new Error('offline');
    if (state.cut && request.method === 'POST') throw new HomeTransportError('offline', 'connection lost');
    const answer = await relay.transport().send(request, signal);
    if (request.method !== 'GET') { now += 1000; await relay.tick(); }
    return answer;
  } };
  const homes = [{ endpoint: `${relay.base}/`, transport, request: async (account: string) => { await relay.start(account, []); return relay.memberRequest(account); } }];
  const owner = await Device.make({ now: clock, homes, namespaces, label: 'Laptop', memberKind: glue.AccountMemberKind.Device });
  const settle = async (device: Device): Promise<void> => {
    for (let n = 0; n < 8; n++) { now += 1000; const ok = await device.session.syncNow(); await relay.tick(); if (ok && device.session.homeIssues.length === 0 && device.session.homeFaults.length === 0) return; }
    throw new Error(device.describe());
  };
  await owner.session.create();
  owner.session.stopSync();
  await settle(owner);
  const flowOf = async (device: Device, passkeys: SoftPasskey[] = []): Promise<LibraryFlow> => {
    const ids = new Map<string, SoftPasskey>();
    for (const key of passkeys) ids.set(await keyIdOf(key), key);
    const flow = new LibraryFlow(device.session, { appName: 'Notes', relyingParty: 'id.example.com', passkey: descriptor => {
      const key = ids.get(glue.account_key_id(descriptor.signing))!, refused = () => Promise.reject(new KeyCustodyError('cancelled', 'closed'));
      return { form: key.form, publicKeys: () => key.publicKeys(), keyDescriptor: () => key.keyDescriptor(), sign: () => key.sign(), sharedSecret: () => key.sharedSecret(),
        assert: (challenge, salt) => state.refusing ? refused() : key.assert(challenge, salt), prf: salt => state.refusing ? refused() : key.prf(salt) };
    } });
    await flow.ownKey(); await flow.keys.refreshDates(); await flow.devices.refresh();
    return flow;
  };
  /** Another device or app on a store of its own, let in with what it asks for. */
  const join = async (label: string, options: { memberKind?: glue.AccountMemberKind; asks?: string[]; services?: ServiceTerms[]; owner?: Device['owner']; /** Beside all it asks for: an end, or other terms. */ terms?: object } = {}): Promise<Device> => {
    const device = await Device.make({ now: clock, homes, label, medium: authorityOnly(owner.medium as MemoryMedium), namespaces: options.asks ?? ['notes'], libraryNamespaces: namespaces, memberKind: options.memberKind ?? glue.AccountMemberKind.Device,
      services: options.services, owner: options.owner });
    await device.session.restore(); device.session.stopSync();
    const asked = JSON.parse(plain<RequestInfo>(glue.account_request_info(await device.session.exportRequest())).termsJson) as object;
    await approveByScan(device.session, owner.session, JSON.stringify({ ...asked, ...options.terms }));
    await settle(owner);
    for (let n = 0; n < 4 && device.session.phase.kind !== 'ready'; n++) { await device.session.syncNow(); await device.session.refresh(); }
    return device;
  };
  /** From now on a change waits an hour. */
  const slow = async () => { await owner.session.performAct('delay.set', { seconds: 3600, veto: { key: await keyIdOf(owner.owner) } }); await settle(owner); };
  return { owner, relay, state, clock, settle, slow, join, flowOf, homes, later: (ms: number) => { now += ms; } };
}
