// Freeze package, stream W3-G, under Bun: a stopped account in the session (spec §1 "A stop"), a home's refusals shown raw
// (§14, §19), and a joining device that is waiting for approval rather than revoked.
import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import {
  gateContent, glue, homeRefusal, HomeWords, init, isResultCode, MemoryDeviceSecrets, MemoryMedium, MemoryPrivateStore, StoppedWords,
  WebCryptoKeyProvider, type HomeAnswer, type HomeConfiguration, type HomeRequest, type HomeTransport,
} from '../src/session/index.js';
import { admitted, approveByScan, Device, note, RelayHome } from './support.ts';
import { BunRelayHost } from './relay-bun.ts';
import { authorityOnly, settle, untilApproved } from './journey.ts';
import { retrySync } from '../src/session/worker.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });
const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);
const b64 = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes));
const hex = async (bytes: Uint8Array): Promise<string> =>
  [...new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(bytes).buffer as ArrayBuffer))].map(b => b.toString(16).padStart(2, '0')).join('');
/** A home's error body: the result, and bytes a session must never echo. */
const refusalBody = (result: string): Uint8Array => utf8(JSON.stringify({ result, detail: 'SECRET-BODY-BYTES' }));

type FixtureKey = { private: string; public: string };
const fixture = JSON.parse(readFileSync(new URL('../../crates/colophon-ffi/tests/host-library.json', import.meta.url).pathname, 'utf8')) as
  { records: Record<string, string>; owner: { signing: FixtureKey; agreement: FixtureKey }; member: { signing: FixtureKey; agreement: FixtureKey } };
const bytesOf = (text: string): Uint8Array => Uint8Array.from(atob(text), c => c.charCodeAt(0));
async function fixtureKeys(of: 'owner' | 'member'): Promise<WebCryptoKeyProvider> {
  const url = (bytes: Uint8Array): string => b64(bytes).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
  const pair = async (key: FixtureKey, name: string, use: KeyUsage, open: KeyUsage[]): Promise<CryptoKeyPair> => {
    const point = bytesOf(key.public);
    const jwk = { kty: 'EC', crv: 'P-256', x: url(point.slice(1, 33)), y: url(point.slice(33)) };
    const algorithm = { name, namedCurve: 'P-256' };
    return {
      privateKey: await crypto.subtle.importKey('jwk', { ...jwk, d: url(bytesOf(key.private)) }, algorithm, false, [use]),
      publicKey: await crypto.subtle.importKey('jwk', jwk, algorithm, true, open),
    };
  };
  return WebCryptoKeyProvider.from({
    signing: await pair(fixture[of].signing, 'ECDSA', 'sign', ['verify']),
    agreement: await pair(fixture[of].agreement, 'ECDH', 'deriveBits', []),
  });
}
/** The library from before 1.0 that `crates/colophon-ffi/tests/v05_stopped.rs` writes: only such a library can be
 *  stopped. Its member may write `notes`. */
async function earlier(): Promise<{ medium: MemoryMedium; member: WebCryptoKeyProvider; owner: WebCryptoKeyProvider }> {
  const medium = new MemoryMedium();
  await medium.write(Object.entries(fixture.records).map(([path, bytes]) => ({ path, bytes: bytesOf(bytes) })));
  return { medium, member: await fixtureKeys('member'), owner: await fixtureKeys('owner') };
}

/**
 * **Test-only, below the 0.5 builders**: a transition raising the account's layout to `layout` (spec §20 "The upgrade
 * door"), signed by the owner controller and written to the device's store. 0.5's write side deliberately builds no
 * `layout` component, so this helper writes the canonical body itself (every value is plain ASCII, keys in order): the
 * account, the anchor (the verified head), the owner as `by` and only signer, the change, the clock. The session's own
 * refresh then records the `activate` (`record_due`), final at once in an account with no home: the device is stopped.
 */
export async function raiseLayout(device: Device, layout = 3, nowMs = Date.now()): Promise<void> {
  const account = device.session.state.libraryId!;
  const last = device.medium.listing().map(e => e.path).filter(p => p.startsWith('authority/')).sort().at(-1)!;
  const envelope = JSON.parse(new TextDecoder().decode(device.medium.read(last))) as { body: string };
  const headBody = Uint8Array.from(atob(envelope.body), c => c.charCodeAt(0));
  const seq = Number(last.slice('authority/'.length, 'authority/'.length + 8));
  const owner = glue.account_key_id((await device.owner.publicKeys()).signing);
  const issued = glue.account_format_date(BigInt(nowMs));
  const body = utf8(`{"account":"${account}","anchor":{"digest":"${await hex(headBody)}","seq":${seq}},"by":"${owner}",`
    + `"change":{"layout":${layout}},"issued":"${issued}","protocol":"colophon/transition/5","signers":["${owner}"]}`);
  const signature = await device.owner.sign(body);
  await device.medium.write([{ path: `transitions/${await hex(body)}.json`, bytes: utf8(`{"body":"${b64(body)}","signature":"${b64(signature)}"}`) }]);
}

describe('a stopped account', () => {
  test('a final raise stops the account: readable, nothing written, no exchange, kept across relaunch; lock and sign-out work', async () => {
    const { medium, member, owner } = await earlier();
    const privateStore = new MemoryPrivateStore(); const secrets = new MemoryDeviceSecrets();
    let sent = 0;
    // A home is configured (so a sync loop exists) but not appointed: the raise is final at once. Any request fails.
    const transport: HomeTransport = { send: async () => { sent++; return { status: 500, headers: [], body: new Uint8Array() }; } };
    const homes: HomeConfiguration[] = [{ endpoint: 'https://home.example/', transport }];
    const make = () => Device.make({ medium, privateStore, secrets, member, owner, homes, createWithoutHome: true });
    const device = await make();
    await device.session.restore();
    expect(device.session.phase.kind).toBe('ready');
    await note(device.session, 'before');
    expect(await admitted(device.session)).toBe(1);
    const head = medium.listing().filter(e => e.path.startsWith('authority/')).length;

    await raiseLayout(device);
    await device.session.flushExternalChanges();
    expect(device.session.phase).toEqual({ kind: 'stopped', seq: head + 1, layout: 3 });
    expect(device.session.lastError).toBeUndefined();
    // Reads go on, as of the stop.
    expect(device.session.hasUsableContent).toBe(true);
    expect(await admitted(device.session)).toBe(1);
    expect(gateContent(device.session.state, true)).toEqual({ kind: 'content', status: StoppedWords.status, actions: [] });
    expect(gateContent(device.session.state, false)).toMatchObject({ kind: 'screen', id: 'library.stopped', actions: [] });
    // A write is refused, and the phase stays.
    await expect(note(device.session, 'after')).rejects.toBeInstanceOf(Error);
    expect(device.session.phase.kind).toBe('stopped');
    expect(medium.listing().filter(e => e.path.startsWith('ops/')).length).toBe(1);
    // No exchange runs: not a failure, and no home is contacted.
    expect(await device.session.syncNow()).toBe(true);
    expect(device.session.state.syncState).toEqual({ kind: 'disabled' });
    expect(sent).toBe(0);
    // Lock and unlock: back to stopped.
    device.session.lock();
    expect(device.session.phase.kind).toBe('locked');
    await device.session.unlock();
    expect(device.session.phase.kind).toBe('stopped');
    device.close();
    // Relaunch: still stopped, still readable; sign-out works.
    const again = await make();
    await again.session.restore();
    again.session.stopSync();
    expect(again.session.phase).toEqual({ kind: 'stopped', seq: head + 1, layout: 3 });
    expect(await admitted(again.session)).toBe(1);
    await again.session.leave();
    expect(again.session.phase.kind).toBe('noLibrary');
    again.close();
  });

  test('a stop survives its evidence going missing: a store without the raise relaunches stopped and writes nothing', async () => {
    const { medium, member, owner } = await earlier();
    const privateStore = new MemoryPrivateStore(); const secrets = new MemoryDeviceSecrets();
    const device = await Device.make({ medium, privateStore, secrets, member, owner });
    await device.session.restore();
    await note(device.session, 'kept');
    const before = new Set(medium.listing().map(e => e.path));
    await raiseLayout(device);
    await device.session.flushExternalChanges();
    expect(device.session.phase.kind).toBe('stopped');
    device.close();
    // A hostile store: every authority and pending file the raise added is gone.
    const reduced = new MemoryMedium();
    await reduced.write(medium.listing().map(e => e.path)
      .filter(p => before.has(p) || !(p.startsWith('authority/') || p.startsWith('transitions/')))
      .map(p => ({ path: p, bytes: medium.read(p) })));
    const again = await Device.make({ medium: reduced, privateStore, secrets, member, owner });
    await again.session.restore();
    expect(again.session.phase.kind).toBe('stopped');
    await expect(note(again.session, 'after')).rejects.toBeInstanceOf(Error);
    expect(await admitted(again.session)).toBe(1);
    again.close();
  });

  test('a record that arrives after the stop is not admitted', async () => {
    const { medium, member, owner } = await earlier();
    const device = await Device.make({ medium, member, owner });
    await device.session.restore();
    await note(device.session, 'one');
    const copyMedium = new MemoryMedium();
    await copyMedium.write(device.medium.listing().map(e => ({ path: e.path, bytes: device.medium.read(e.path) })));
    const held = new Set(device.medium.listing().map(e => e.path));
    const copy = await Device.make({ medium: copyMedium, member, owner });
    await copy.session.restore();
    expect(copy.session.phase.kind).toBe('ready');
    await note(copy.session, 'late');
    const late = copyMedium.listing().map(e => e.path).filter(p => p.startsWith('ops/') && !held.has(p));
    expect(late.length).toBe(1);
    await raiseLayout(device);
    await device.session.flushExternalChanges();
    expect(device.session.phase.kind).toBe('stopped');
    const shown = await admitted(device.session);
    await device.medium.write(late.map(p => ({ path: p, bytes: copyMedium.read(p) })));
    await device.session.flushExternalChanges();
    expect(await admitted(device.session)).toBe(shown);
    copy.close(); device.close();
  });

  test('an entry this version cannot read never hides the library: a write says to update, and reads go on', async () => {
    // Galley issue 178, gap 1 (6 Dec): after an entry it could not read arrived, every write a client made failed as "The
    // library is not ready", with no hint to update. A write now says what is needed, and reads go on.
    const device = await Device.make({ ...await earlier(), createWithoutHome: true });
    await device.session.restore();
    device.session.stopSync();
    await note(device.session, 'before');
    await raiseLayout(device);
    // No refresh first: the write itself meets the stop.
    const failed = await note(device.session, 'after').then(() => undefined, (e: unknown) => e);
    expect(String(failed)).toContain('Update to a newer Colophon to keep writing to this library');
    expect(String(failed)).not.toContain('not ready');
    expect(device.session.phase.kind).toBe('stopped');
    expect(device.session.hasUsableContent).toBe(true);
    expect(await admitted(device.session)).toBe(1);
    device.close();
  });

  test('a raise that is not yet recorded stops nothing', async () => {
    const device = await Device.make(await earlier());
    await device.session.restore();
    await raiseLayout(device, 3, Date.now() + 3_600_000);
    await device.session.flushExternalChanges();
    expect(device.session.phase.kind).not.toBe('stopped');
    device.close();
  });
});

describe("a home's refusals", () => {
  test('the result grammar is bounded and nothing else is read', () => {
    for (const good of ['refused:overQuota', 'refused:noEntitlement', 'refused:closed', 'refused:notProvisioned', 'refused:somethingNew2', 'unavailable']) expect(isResultCode(good)).toBe(true);
    for (const bad of ['refused:', 'refused:Upper', 'refused:a-b', 'refused:<script>', 'refused:' + 'a'.repeat(49), 'nope', 'refused:é']) expect(isResultCode(bad)).toBe(false);
    const waits = (status: number, value: string) => homeRefusal({ status, headers: [{ name: 'Retry-After', value }], body: new Uint8Array() })?.retryAfterSeconds;
    expect(['0', '30', '3600', '172800', '999999999999999999999'].map(value => waits(403, value))).toEqual([1, 30, 3_600, 3_600, 3_600]);
    expect([403, 429, 503].map(status => waits(status, 'Sun, 27 Dec 2026 12:00:00 GMT'))).toEqual([undefined, 5, 5]);
    expect(homeRefusal({ status: 410, headers: [{ name: 'Retry-After', value: '30' }], body: refusalBody('refused:closed') })).toEqual({ status: 410, code: 'refused:closed', retryAfterSeconds: 30 });
    expect(homeRefusal({ status: 410, headers: [], body: refusalBody('refused:<x>') })).toBeUndefined();
    expect(homeRefusal({ status: 200, headers: [], body: refusalBody('refused:closed') })).toBeUndefined();
  });

  async function world(): Promise<{ relay: RelayHome; transport: HomeTransport; answer: { fn?: (r: HomeRequest) => HomeAnswer | undefined }; sent: { n: number } }> {
    const relay = await RelayHome.make(host, `https://home.test/v1/accounts/refusal-${crypto.randomUUID().slice(0, 8)}`);
    const inner = relay.transport();
    const answer: { fn?: (r: HomeRequest) => HomeAnswer | undefined } = {};
    const sent = { n: 0 };
    const transport: HomeTransport = { send: async (request, signal) => { sent.n++; return answer.fn?.(request) ?? inner.send(request, signal); } };
    return { relay, transport, answer, sent };
  }

  test('an owner-signed namespace.add a home cannot read leaves record sync running and is retried after the home upgrades', async () => {
    const { relay, transport, answer, sent } = await world();
    let clockOffset = 0;
    const homes: HomeConfiguration[] = [{
      endpoint: `${relay.base}/`, transport,
      request: async account => { await relay.start(account, []); return relay.memberRequest(account); },
    }];
    const device = await Device.make({ homes, history: 'public', now: () => Date.now() + clockOffset });
    await device.session.create();
    device.session.stopSync();
    await note(device.session, 'before');
    expect(await settle(device)).toBe(true);
    const second = await Device.make({
      medium: authorityOnly(device.medium as MemoryMedium),
      homes: [{ endpoint: `${relay.base}/`, transport: relay.transport() }],
    });
    await second.session.restore();
    second.session.stopSync();
    await approveByScan(second.session, device.session);
    expect(await settle(device)).toBe(true);
    await untilApproved(second);
    expect(await settle(second)).toBe(true);

    const uploads: string[] = [];
    const records = new Set<string>();
    let oldHome = true;
    let refusal: number | undefined;
    answer.fn = request => {
      if (request.method === 'PUT' && request.url.includes('/records/ops/')) records.add(request.url);
      if (request.method !== 'POST' || !request.url.endsWith('/authority')) return;
      const { entries } = JSON.parse(new TextDecoder().decode(request.body)) as { entries: { body: string }[] };
      const entry = entries.find(e => JSON.parse(atob(e.body)).kind === 'namespace.add');
      if (!entry) return;
      uploads.push(entry.body);
      if (refusal) return {
        status: refusal, headers: [{ name: 'Retry-After', value: '5' }],
        body: refusalBody('refused:conflict'),
      };
      if (oldHome) return {
        status: 422, headers: [{ name: 'Retry-After', value: '10' }],
        body: refusalBody('newerFormat'),
      };
    };
    await device.session.addNamespaces([{
      namespace: 'work',
      kinds: [{ name: 'task', version: 2, merge: 'replace', maxBytes: 120, required: ['status'], fields: { status: { type: 'string' } } }],
    }]);
    expect(await device.session.syncNow()).toBe(true);
    expect(device.session.homeFaults).toEqual([]);
    expect(device.session.homeIssues).toEqual([{
      home: relay.id, problem: { kind: 'authorityDeferred',
        warning: 'Home https://home.test needs Colophon 0.8.0 or later to read the refused entry. This device will retry the upload.' },
    }]);
    expect(device.session.phase.kind).toBe('ready');
    expect(await admitted(device.session)).toBe(1);
    expect(uploads.length).toBe(2); // offered as it was made, then sent by the sync
    await note(second.session, 'from-the-other-device');
    expect(await settle(second)).toBe(true);
    expect(await device.session.syncNow()).toBe(true);
    expect(await admitted(device.session)).toBe(2);
    for (const id of ['while-home-is-old', 'still-writing']) {
      await note(device.session, id);
      expect(await device.session.syncNow()).toBe(true);
    }
    expect(records.size).toBe(2);
    expect(await admitted(device.session)).toBe(4);
    expect(uploads.length).toBe(2);
    const refusedEntry = uploads.at(-1);
    expect(refusedEntry).toBeDefined();
    oldHome = false;
    clockOffset += 10_000;
    // Only newerFormat defers one upload. Other authority refusals pause contact with the home.
    for (const status of [403, 422]) {
      refusal = status;
      expect(await device.session.syncNow()).toBe(false);
      expect(device.session.homeIssues).toEqual([{
        home: relay.id, problem: { kind: 'remoteCallRefused', code: 'refused:conflict', retryAfterSeconds: 5 },
      }]);
      expect(device.session.homeFaults.some(f => f.fault.kind === glue.ExchangeFaultKind.Refused)).toBe(true);
      const requests = sent.n;
      expect(await device.session.syncNow()).toBe(false);
      expect(sent.n).toBe(requests);
      clockOffset += 5_001;
    }
    refusal = undefined;
    const beforeUpgrade = uploads.length;
    expect(await device.session.syncNow()).toBe(true);
    expect(uploads[beforeUpgrade]).toBe(refusedEntry);
    expect(device.session.homeIssues).toEqual([]);
    expect(device.session.homeFaults).toEqual([]);
    expect(await settle(second)).toBe(true);
    expect(second.session.phase.kind).toBe('ready');
    await note(second.session, 'after-receiving-the-owner-entry');
    expect(await settle(second)).toBe(true);
    expect(await settle(device)).toBe(true);
    expect(await admitted(device.session)).toBe(5);
    second.close();
    device.close();
  }, 60_000);

  test('unknown and reserved names refuse only that request; Retry-After is honoured; a 503 is an unavailable home', async () => {
    const { relay, transport, answer, sent } = await world();
    let clockOffset = 0;
    const homes: HomeConfiguration[] = [{ endpoint: `${relay.base}/`, transport, request: async account => { await relay.start(account, []); return relay.memberRequest(account); } }];
    const device = await Device.make({ homes, history: 'public', now: () => Date.now() + clockOffset });
    await device.session.create();
    device.session.stopSync();
    expect(await device.session.syncNow()).toBe(true);
    for (const [code, status] of [['refused:overQuota', 507], ['refused:noEntitlement', 402], ['refused:closed', 410], ['refused:somethingNew', 409]] as const) {
      answer.fn = r => (r.method === 'PUT' && r.url.includes('/records/ops/') ? { status, headers: [], body: refusalBody(code) } : undefined);
      await note(device.session, `n-${status}`);
      await device.session.syncNow();
      expect(device.session.homeIssues.some(i => i.problem.kind === 'remoteCallRefused' && i.problem.code === code)).toBe(true);
      expect(JSON.stringify(device.session.homeIssues)).not.toContain('SECRET');
      expect(device.session.phase.kind).toBe('ready');
    }
    // `refused:notProvisioned` (403) ends the pass, as a refused call does, and is only the home's word.
    answer.fn = r => (r.url.endsWith('/head') ? undefined : { status: 403, headers: [], body: refusalBody('refused:notProvisioned') });
    await device.session.syncNow();
    expect(device.session.homeIssues.some(i => i.problem.kind === 'remoteCallRefused' && i.problem.code === 'refused:notProvisioned')).toBe(true);
    // A refusal by name to a request that carried no call is not retried with a call.
    expect(device.session.homeIssues.some(i => i.problem.kind === 'callRefused')).toBe(false);
    expect(device.session.phase.kind).toBe('ready');
    // `503 {"result":"unavailable"}`: the home is not available, retried with backoff; never the device being stopped.
    answer.fn = () => ({ status: 503, headers: [], body: refusalBody('unavailable') });
    expect(await device.session.syncNow()).toBe(false);
    expect(device.session.state.syncState).toEqual({ kind: 'offline', reason: HomeWords.unavailable });
    expect(device.session.homeIssues.some(i => i.problem.kind === 'homeUnavailable')).toBe(true);
    expect(device.session.phase.kind).not.toBe('stopped');
    expect(device.session.hasUsableContent).toBe(true);
    // A named refusal of one signed write does not deny the signed reads.
    await note(device.session, 'signed-put');
    for (const [method, code, state] of [['PUT', 'refused:subscriptionLapsed', 'offline'], ['GET', 'refused:revoked', 'unauthorized']] as const) {
      answer.fn = r => r.method === method && r.headers.some(h => h.name.toLowerCase() === 'authorization')
        ? { status: 403, headers: [{ name: 'Retry-After', value: '10' }], body: refusalBody(code) } : undefined;
      const previous = device.session.state.lastSyncedMs;
      expect(await device.session.syncNow()).toBe(false);
      const requests = sent.n;
      expect(device.session.state.syncState.kind).toBe(state);
      expect(await device.session.syncNow()).toBe(false);
      expect(device.session.state.syncState.kind).toBe(state);
      expect(device.session.state.lastSyncedMs).toBe(previous);
      expect(device.session.homeIssues).toEqual([{ home: relay.id, problem: { kind: 'remoteCallRefused', code, retryAfterSeconds: 10 } }]);
      expect(sent.n).toBe(requests);
      clockOffset += 10_001;
    }
    answer.fn = undefined;
    expect(await settle(device)).toBe(true);
    // The relay's rate limit sends a bare 429. A deadline also defers a named 401 challenge.
    const last = device.session.state.lastSyncedMs;
    for (const [status, named] of [[429, false], [503, false], [401, true], [429, true]] as const) {
      const body = named ? refusalBody('refused:window') : new Uint8Array();
      answer.fn = () => ({ status, headers: [{ name: 'Retry-After', value: '120' }], body });
      const problem = named ? { kind: 'remoteCallRefused', code: 'refused:window', retryAfterSeconds: 120 }
        : { kind: 'homeUnavailable', retryAfterSeconds: 120 };
      const before = sent.n;
      for (let i = 0; i < 2; i++) {
        expect(await device.session.syncNow()).toBe(false);
        expect(device.session.homeIssues).toEqual([{ home: relay.id, problem }]);
        expect(device.session.state.syncState.kind).toBe('offline');
        expect(device.session.state.lastSyncedMs).toBe(last);
        expect(sent.n).toBe(before + 1);
      }
      // A busy answer is waited out with up to a quarter more (at most 60 s), spread per device.
      clockOffset += 150_001;
    }
    device.close();
  });

  test('a home that is full for one writer is not a busy home: the pass goes on, and the next one asks at once', async () => {
    const { relay, transport, answer } = await world();
    const homes: HomeConfiguration[] = [{ endpoint: `${relay.base}/`, transport, request: async account => { await relay.start(account, []); return relay.memberRequest(account); } }];
    const device = await Device.make({ homes, history: 'public' });
    await device.session.create();
    device.session.stopSync();
    expect(await device.session.syncNow()).toBe(true);
    await note(device.session, 'refused');
    await note(device.session, 'after');
    let refused = '';
    const others = new Set<string>();
    answer.fn = r => {
      if (r.method !== 'PUT' || !r.url.includes('/records/ops/')) return undefined;
      refused ||= r.url;
      if (r.url !== refused) { others.add(r.url); return undefined; }
      return { status: 429, headers: [{ name: 'Retry-After', value: '3600' }], body: refusalBody('refused:overQuota') };
    };
    await device.session.syncNow();
    expect(others.size).toBe(1);
    expect(device.session.homeIssues).toEqual([{ home: relay.id, problem: { kind: 'remoteCallRefused', code: 'refused:overQuota', retryAfterSeconds: 3600 } }]);
    answer.fn = undefined;
    expect(await device.session.syncNow()).toBe(true);
    expect(device.session.homeIssues).toEqual([]);
    device.close();
  });

  test('the exchange after a busy answer waits for the time the home named, and a pass that only found it waiting is no failure', async () => {
    const { relay, transport, answer, sent } = await world();
    const homes: HomeConfiguration[] = [{ endpoint: `${relay.base}/`, transport, request: async account => { await relay.start(account, []); return relay.memberRequest(account); } }];
    let clockOffset = 0;
    const device = await Device.make({ homes, history: 'public', now: () => Date.now() + clockOffset });
    await device.session.create();
    expect(await settle(device)).toBe(true);
    // The sync itself lasts longer than the wait, which counts from the answer.
    answer.fn = () => { clockOffset += 300_000; return { status: 503, headers: [{ name: 'Retry-After', value: '120' }], body: new Uint8Array() }; };
    const job = device.session as unknown as { runSyncJob(): Promise<{ afterMs: number }>; syncFailures: number };
    expect((await job.runSyncJob()).afterMs).toBeGreaterThan(110_000);
    const [asked, failures] = [sent.n, job.syncFailures];
    for (let i = 0; i < 3; i++) {
      const next = await job.runSyncJob();
      expect(next.afterMs).toBeGreaterThan(110_000);
      expect(next.afterMs).toBeLessThanOrEqual(150_000);
    }
    expect([sent.n, job.syncFailures]).toEqual([asked, failures]);
    // The engine alone knows it now. A pass that may ask nothing is no sync.
    (device.session.worker as unknown as { retry: Map<string, unknown> }).retry.clear();
    expect(await device.session.syncNow()).toBe(false);
    expect(sent.n).toBe(asked);
    // A clock set back by a day doesn't make the wait a day longer.
    clockOffset = -86_400_000;
    expect(await device.session.syncNow()).toBe(false);
    expect(sent.n).toBe(asked + 1);
    device.close();
  });

  test('one busy home does not slow the exchange with another: only a home that was asked and failed counts', async () => {
    const relays = await Promise.all(['one', 'two'].map(name => RelayHome.make(host, `https://${name}.test/v1/accounts/busy-${crypto.randomUUID().slice(0, 8)}`)));
    const sent = [0, 0];
    let busy = false;
    const homes = relays.map((relay, i): HomeConfiguration => {
      const inner = relay.transport();
      return { endpoint: `${relay.base}/`, transport: { send: async (request, signal) => {
        sent[i]!++;
        return busy && i === 0 ? { status: 503, headers: [{ name: 'Retry-After', value: '3600' }], body: new Uint8Array() } : inner.send(request, signal);
      } }, request: async account => { await relay.start(account, relays.filter(other => other !== relay)); return relay.memberRequest(account); } };
    });
    const device = await Device.make({ homes, history: 'public', headQuorum: 1 });
    await device.session.create();
    expect(await settle(device)).toBe(true);
    busy = true;
    const job = device.session as unknown as { runSyncJob(): Promise<{ afterMs: number }>; syncFailures: number };
    await job.runSyncJob();
    expect(job.syncFailures).toBe(1);
    for (let i = 0; i < 3; i++) {
      const before = [...sent];
      const next = await job.runSyncJob();
      expect(sent[0]).toBe(before[0]!);
      expect(sent[1]).toBeGreaterThan(before[1]!);
      expect(job.syncFailures).toBe(1);
      expect(next.afterMs).toBeLessThanOrEqual(device.session.duties.pollIntervalMs);
    }
    device.close();
  }, 60_000);

  test('the wait after a failure keeps the backoff, a busy home\'s time and the other home\'s poll', () => {
    const wait = (inMs: number, everyHome: boolean) => ({ inMs, everyHome, failed: true });
    expect(retrySync(1, 1, undefined, 60_000)).toBe(1_000);
    expect(retrySync(20, 1, undefined, 60_000)).toBe(60_000);
    expect(retrySync(1, 1, wait(120_000, true), 60_000)).toBe(120_000);
    expect(retrySync(1, 1, wait(120_000, false), 60_000)).toBe(60_000);
    expect(retrySync(6, 1, wait(2_000, true), 60_000)).toBe(32_000);
    // However often the busy one failed, the other is asked at its poll.
    expect(retrySync(6, 1, wait(2_000, false), 20_000)).toBe(20_000);
    expect(retrySync(20, 1, wait(2_000, false), 20_000)).toBe(20_000);
    expect(retrySync(0, 1, wait(2_000, false), 60_000)).toBe(2_000);
  });

  test('a joining device is waiting for approval, not revoked; an approved one sees the refusal as received', async () => {
    const { relay, transport, answer, sent } = await world();
    const creator: HomeConfiguration[] = [{ endpoint: `${relay.base}/`, transport, request: async account => { await relay.start(account, []); return relay.memberRequest(account); } }];
    const first = await Device.make({ homes: creator, history: 'public' });
    await first.session.create();
    first.session.stopSync();
    const joining = await Device.make({ medium: first.medium, homes: [{ endpoint: `${relay.base}/`, transport }], createWithoutHome: false });
    await joining.session.restore();
    joining.session.stopSync();
    expect(joining.session.phase.kind).toBe('waitingForApproval');
    answer.fn = r => (r.url.endsWith('/head') ? undefined : { status: 403, headers: [], body: refusalBody('refused:revoked') });
    await joining.session.syncNow();
    expect(joining.session.homeIssues.some(i => i.problem.kind === 'waitingForApproval')).toBe(true);
    expect(joining.session.homeIssues.some(i => i.problem.kind === 'remoteCallRefused')).toBe(false);
    expect(joining.session.phase.kind).toBe('waitingForApproval');
    await first.session.syncNow();
    expect(first.session.homeIssues.some(i => i.problem.kind === 'remoteCallRefused' && i.problem.code === 'refused:revoked')).toBe(true);
    expect(first.session.phase.kind).toBe('ready');
    // A delayed challenge does not change the joining device's standing or deny a signed request.
    answer.fn = () => ({ status: 401, headers: [{ name: 'Retry-After', value: '30' }], body: refusalBody('refused:revoked') });
    const before = sent.n;
    for (let i = 0; i < 2; i++) {
      expect(await joining.session.syncNow()).toBe(false);
      expect(joining.session.state.syncState.kind).toBe('offline');
      expect(joining.session.phase.kind).toBe('waitingForApproval');
      expect(joining.session.homeIssues).toEqual([{ home: relay.id, problem: { kind: 'waitingForApproval' } }]);
      expect(sent.n).toBe(before + 1);
    }
    joining.close(); first.close();
  });
});
