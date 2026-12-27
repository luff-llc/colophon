import { afterAll, beforeAll, expect, test } from 'bun:test';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CallVerifier, FileReplayStore, HomeAuthority, MEMBERSHIP_PURPOSE, MemoryReplayStore } from '../src/server/index.js';
import { glue, init, MemoryMedium, signRequest, WebCryptoKeyProvider, type AsyncKeyProvider } from '../src/session/index.js';
import { requestCallArgs } from '../src/session/request.js';
import { authorityOnly } from './journey.ts';
import { BunRelayHost } from './relay-bun.ts';
import { assert, b64url, Device, RelayHome } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });

const AUDIENCE = 'https://tasks.test/v1';
const PURPOSE = 'task.read';
const OTHER_PURPOSE = 'task.write';
const T0 = Date.parse('2026-11-20T09:00:00Z');
const iso = (ms: number): string => new Date(ms).toISOString().replace('.000Z', 'Z');
const PATH = '/tasks?project=demo';
const BODY = '{"limit":1}';
const pathCondition = { eq: ['args.path', PATH] };

function request(call?: string, method = 'POST', url = AUDIENCE + PATH, body = BODY): Request {
  return new Request(url, { method, body, headers: call === undefined ? {} : { Authorization: `Colophon ${call}` } });
}

/** The session refuses to produce these calls. Change a valid body's fields and sign as a raw caller would. */
async function resign(call: string, keys: AsyncKeyProvider, change: Record<string, unknown>): Promise<string> {
  const encoder = new TextEncoder();
  const envelope = JSON.parse(atob(call.replace(/-/g, '+').replace(/_/g, '/'))) as { body: string };
  const original = JSON.parse(atob(envelope.body)) as Record<string, unknown>;
  const body = encoder.encode(JSON.stringify({ ...original, ...change }));
  const base64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
  return b64url(encoder.encode(JSON.stringify({ body: base64(body), signature: base64(await keys.sign(body)) })));
}

test('a granted service call is verified, reserved durably, and refused when standing changes', async () => {
  let now = T0;
  const clock = () => now;
  const home = await RelayHome.make(host, 'https://tasks.test/v1/accounts/operator', clock);
  const operator = await Device.make({ now: clock, history: 'public', homes: [{
    endpoint: `${home.base}/`, transport: home.transport(),
    request: async account => { await home.start(account, []); return home.memberRequest(account); },
  }] });
  const devices = [operator];
  const work = mkdtempSync(join(tmpdir(), 'colophon-call-replay-'));
  const path = join(work, 'replay.log');
  let disk = FileReplayStore.open(path, { now: clock });
  const options = { audiences: [AUDIENCE], purposes: [PURPOSE, OTHER_PURPOSE], now: clock };
  const memory = () => new CallVerifier({ ...options, replayStore: new MemoryReplayStore() });
  const diskVerifier = () => new CallVerifier({ ...options, replayStore: disk });
  const settle = async (device: Device): Promise<void> => {
    for (let n = 0; n < 6; n++) {
      now += 1000;
      const ok = await device.session.syncNow();
      await home.tick();
      if (ok && device.session.homeIssues.length === 0 && device.session.homeFaults.length === 0) return;
    }
    throw new Error(`did not settle: ${device.describe()}`);
  };
  try {
    await operator.session.create();
    operator.session.stopSync();
    await settle(operator);
    const member = await Device.make({ now: clock, medium: authorityOnly(operator.medium as MemoryMedium), namespaces: [],
      services: [{ audience: AUDIENCE, purposes: [PURPOSE, OTHER_PURPOSE] }],
      homes: [{ endpoint: `${home.base}/`, transport: home.transport() }] });
    devices.push(member);
    await member.session.restore();
    member.session.stopSync();
    const expires = T0 + 420_000;
    const scanned = await operator.session.scanRequest(await member.session.exportRequest());
    await operator.session.approve(scanned.request, scanned.pairing, {
      services: [{ audience: AUDIENCE, purposes: [PURPOSE] }], expires: iso(expires),
      conditions: [pathCondition],
    });
    await settle(operator);
    for (let n = 0; n < 6 && member.session.phase.kind !== 'ready'; n++) {
      await member.session.syncNow();
      await member.session.refresh();
      await home.tick();
    }
    assert(member.session.phase.kind === 'ready', member.describe());
    const account = operator.session.libraryId;
    assert(account !== undefined, 'operator account ID');
    const source = () => new HomeAuthority({ account, homes: [home.base], transport: home.transport(), now: clock });
    const authority = source();
    const stale = await authority.load();
    expect(stale.heads.length).toBe(1);
    expect(await authority.load()).toBe(stale);
    // The default headMaxAge is 300 seconds. Refresh the member so it can sign a new call
    // while the verifier still has a copy of the old, once-valid signed head.
    now += 301_000;
    await home.tick();
    // A member granted only a conditioned service call cannot make home calls of its own, so it
    // is refreshed without requiring an issue-free pass (history here is public).
    for (let n = 0; n < 3; n++) { now += 1000; await member.session.syncNow(); await member.session.refresh(); await home.tick(); }
    const sign = () => signRequest(member.session, AUDIENCE, PURPOSE, request());
    const call = await sign();
    let verifier = diskVerifier();
    await expect(verifier.verify(request(call), stale)).rejects.toMatchObject({
      code: 'stale', message: 'too few fresh heads from current homes',
    });
    const objects = await authority.load();
    expect(objects.heads.length).toBe(1);
    expect(objects.heads).not.toEqual(stale.heads);
    await expect(verifier.verify(request(call, 'PUT'), authority)).rejects.toMatchObject({ code: 'requestMismatch' });
    await expect(verifier.verify(request(call, 'POST', AUDIENCE + '/tasks?project=else'), authority))
      .rejects.toMatchObject({ code: 'requestMismatch' });
    await expect(verifier.verify(request(call, 'POST', AUDIENCE + PATH, '{"limit":2}'), authority))
      .rejects.toMatchObject({ code: 'requestMismatch' });
    await expect(verifier.verify(request(call, 'POST', 'https://other.test/v1' + PATH), authority))
      .rejects.toMatchObject({ code: 'requestMismatch' });
    // Only the path the server routes is signed or taken, in its final form.
    for (const path of [
      '/tasks/../admin', '/tasks/%2e%2E/admin', '/tasks/..%2fadmin', '/tasks%5C..%5cadmin', '/./tasks',
      '//admin', '/tasks//admin', '/tasks//', '/%2Fadmin', '/tasks/%2F/admin', '/tasks/a%2Fb', '/tasks/%5Cadmin',
      '/tasks/..;/admin', '/tasks/..%3Bx/admin', '/admin;x', '/admin%3Bx', '/a:b', '/%61dmin', '/tasks/%7Ea', '/tasks/%c3%a9',
      '/%2561dmin', '/%252e%252e/admin', '/%C0%AE%C0%AE/admin', '/a%C0%AFb', '/admin%00', '/admin%0A', '/..%00/admin',
      '/%zz', '/a%', '/%C2%85',
    ]) {
      const raw = { method: 'POST', url: AUDIENCE + path };
      await expect(signRequest(member.session, AUDIENCE, PURPOSE, raw)).rejects.toThrow(/final form/);
      await expect(verifier.verify({ ...raw, headers: { Authorization: `Colophon ${call}` } }, authority))
        .rejects.toMatchObject({ code: 'requestMismatch', message: 'Could not bind the HTTP request' });
    }
    for (const path of ['admin', '#', '/tasks#admin']) {
      await expect(requestCallArgs(AUDIENCE, { method: 'GET', url: AUDIENCE + path })).rejects.toThrow(/HTTPS call audience/);
    }
    for (const path of ['', '/', '/tasks/', '/...', '/%EF%BC%8E%EF%BC%8E/%EF%BC%8F', '/tasks/~me/...a_b-c/v1.2/v1..2', "/a%20b%3Av1!'()*", '/%C3%A9/%F0%9F%93%9A', '/tasks?next=../x;//%61', '?a=%2F']) {
      expect((await requestCallArgs(AUDIENCE, { method: 'GET', url: AUDIENCE + path })).path).toBe(path);
    }
    // A backslash is never sent as it is; a URL parser turns it into a slash.
    const backslash = { method: 'POST', url: AUDIENCE + '/tasks\\..\\admin' };
    await expect(signRequest(member.session, AUDIENCE, PURPOSE, backslash)).rejects.toThrow(TypeError);
    await expect(verifier.verify({ ...backslash, headers: { Authorization: `Colophon ${call}` } }, authority))
      .rejects.toMatchObject({ code: 'requestMismatch', message: 'Could not bind the HTTP request' });
    const unbound = await member.session.signCall(AUDIENCE, PURPOSE, { path: PATH });
    await expect(verifier.verify(request(unbound), authority)).rejects.toMatchObject({ code: 'requestMismatch' });
    const caller = await verifier.verify(request(call), authority);
    expect(caller).toMatchObject({
      kind: 'member', id: member.session.memberId, purpose: PURPOSE, args: { method: 'POST', path: PATH },
      grantTerms: { member: { purposes: [PURPOSE], conditions: [pathCondition] }, expiresAt: expires },
    });
    await verifier.complete(caller.requestId, 'ok');
    await expect(verifier.verify(request(call), objects)).rejects.toMatchObject({ code: 'replayed' });

    // A membership proof: the member's own call with the reserved purpose, granted no service at the checker.
    const CHECKER = 'https://checker.test';
    const proofBody = JSON.stringify({ library: account, tunnel: 't'.repeat(32) });
    const proofRequest = (signed?: string) => new Request(CHECKER + '/api/paid/v1/membership', {
      method: 'POST', body: proofBody, headers: signed === undefined ? {} : { Authorization: `Colophon ${signed}` },
    });
    const checker = () => new CallVerifier({ audiences: [CHECKER], purposes: [MEMBERSHIP_PURPOSE], now: clock, replayStore: new MemoryReplayStore() });
    const proof = await signRequest(member.session, CHECKER, MEMBERSHIP_PURPOSE, proofRequest());
    const proven = await checker().verifyMembership(proofRequest(proof), objects);
    expect(proven).toMatchObject({ kind: 'member', id: member.session.memberId, purpose: MEMBERSHIP_PURPOSE });
    // Only the membership verifier takes that purpose, and it takes nothing else.
    await expect(checker().verify(proofRequest(proof), objects)).rejects.toMatchObject({ code: 'notGranted' });
    await expect(new CallVerifier({ ...options, purposes: [PURPOSE], replayStore: new MemoryReplayStore() })
      .verifyMembership(request(await sign()), objects)).rejects.toMatchObject({ code: 'notGranted' });
    await expect(checker().verifyMembership(new Request(CHECKER + '/api/paid/v1/membership', {
      method: 'POST', body: JSON.stringify({ library: account, tunnel: 'u'.repeat(32) }),
      headers: { Authorization: `Colophon ${proof}` },
    }), objects)).rejects.toMatchObject({ code: 'requestMismatch' });
    const uncommitted = await sign();
    const committed = await sign();
    const pending = await verifier.verify(request(uncommitted), objects);
    const committedCaller = await verifier.verify(request(committed), objects);
    const effect = { callDigest: committedCaller.callDigest, effect: 'tx-1', result: 'saved' };
    // Closing the log leaves pending rows exactly as a process exiting after reserve would.
    disk.close();
    writeFileSync(path + '.compact', 'interrupted compaction');
    disk = FileReplayStore.open(path, { now: clock, effectRecord: row => row.digest === effect.callDigest ? effect : undefined });
    verifier = diskVerifier();
    expect(disk.lookup(pending.replayKey, now)).toMatchObject({ state: 'abandoned' });
    expect(disk.lookup(committedCaller.replayKey, now)).toMatchObject({ state: 'completed', result: 'saved', effect });
    await expect(verifier.verify(request(committed), objects)).rejects.toMatchObject({ code: 'replayed' });
    await expect(verifier.verify(request(uncommitted), objects)).rejects.toMatchObject({ code: 'replayed' });
    await expect(verifier.verify(request(call), objects)).rejects.toMatchObject({ code: 'replayed' });

    const fresh = await sign();
    const cancelled = await verifier.verify(request(fresh), objects);
    await verifier.abandon(cancelled.requestId);
    await expect(verifier.verify(request(fresh), objects)).rejects.toMatchObject({ code: 'replayed' });
    const retry = await verifier.verify(request(await sign()), objects);
    await verifier.complete(retry, 'ok');

    const concurrent = await sign();
    const races = await Promise.allSettled([verifier.verify(request(concurrent), objects), verifier.verify(request(concurrent), objects)]);
    const accepted = races.find(result => result.status === 'fulfilled');
    assert(accepted?.status === 'fulfilled', 'one caller wins the reservation');
    expect(races.filter(result => result.status === 'fulfilled')).toEqual([accepted]);
    expect(races.find(result => result.status === 'rejected')).toMatchObject({ reason: { code: 'replayed' } });
    await verifier.complete(accepted.value, 'ok');

    const otherAudience = new CallVerifier({ ...options, audiences: ['https://other.test/v1'], replayStore: new MemoryReplayStore() });
    await expect(otherAudience.verify(request(call), objects)).rejects.toMatchObject({ code: 'wrongAudience' });
    await expect(memory().verify(new Request(AUDIENCE), objects)).rejects.toMatchObject({ code: 'noCall' });
    await expect(memory().verify(request('!'), objects)).rejects.toMatchObject({ code: 'malformed' });
    await expect(memory().verify(request(call), { ...objects, heads: [] })).rejects.toMatchObject({ code: 'stale' });
    const withheld = await resign(call, member.member, { purpose: OTHER_PURPOSE });
    await expect(memory().verify(request(withheld), objects)).rejects.toMatchObject({ code: 'notGranted' });
    const outsider = await WebCryptoKeyProvider.generate();
    const outsiderKey = (await outsider.publicKeys()).signing;
    const stranger = await resign(call, outsider, {
      key: btoa(String.fromCharCode(...outsiderKey)), signer: { member: glue.account_key_id(outsiderKey) },
    });
    await expect(memory().verify(request(stranger), objects)).rejects.toMatchObject({ code: 'notMember' });

    // The same original authority objects allow testing expiry independently of revocation.
    const memberId = member.session.memberId;
    assert(memberId !== undefined, 'approved member ID');
    await operator.session.revoke(memberId);
    await settle(operator);
    await expect(memory().verify(request(call), source())).rejects.toMatchObject({ code: 'revoked' });
    await expect(checker().verifyMembership(proofRequest(proof), source())).rejects.toMatchObject({ code: 'revoked' });
    now = expires + 1000;
    await expect(memory().verify(request(call), objects)).rejects.toMatchObject({ code: 'expired' });
  } finally {
    disk.close();
    for (const device of devices) device.close();
    rmSync(work, { recursive: true, force: true });
  }
}, 180_000);

test('the file replay log drops an incomplete line and retains terminal rows through the Rust boundary', () => {
  const work = mkdtempSync(join(tmpdir(), 'colophon-call-replay-'));
  const path = join(work, 'replay.log');
  const key = { account: 'a'.repeat(64), audience: AUDIENCE, actingKey: 'b'.repeat(32), purpose: PURPOSE, requestId: 'request' };
  const row = { key, digest: 'c'.repeat(64), at: T0 };
  let disk = FileReplayStore.open(path, { now: () => T0 });
  try {
    expect(disk.reserve(row)).toBe('reserved');
    disk.complete(key, 'ok');
    disk.close();
    writeFileSync(path, readFileSync(path, 'utf8') + '{"key":');
    const boundary = T0 + 7_260_000;
    disk = FileReplayStore.open(path, { now: () => boundary });
    expect(disk.lookup(key, boundary)).toMatchObject({ state: 'completed' });
    expect(disk.lookup(key, boundary + 1)).toBeUndefined();
    expect(disk.reserve({ ...row, at: boundary + 1 })).toBe('reserved');
    disk.close();
    disk = FileReplayStore.open(path, { now: () => boundary + 1 });
    expect(disk.lookup(key, boundary + 1)).toMatchObject({ state: 'abandoned', at: boundary + 1 });
  } finally {
    disk.close();
    rmSync(work, { recursive: true, force: true });
  }
});
