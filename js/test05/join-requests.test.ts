// Devices and apps asking to join, listed and answered by a browser that holds a key of the library, over the real relay:
// Don't Allow reaches the one that asked, Allow goes through the check, and what the home says is not believed as it is.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { glue, HomeTransportError, init, LibraryFlow, requestCheck, type HomeTransport } from '../src/session/index.js';
import { postRequest } from '../src/session/home-inbox.js';
import { JoinWait } from '../src/session/join-wait.js';
import { BunRelayHost } from './relay-bun.ts';
import { Device, RelayHome } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });

async function library(through: (home: HomeTransport) => HomeTransport = home => home, memberKind = glue.AccountMemberKind.Device) {
  let now = Date.parse('2026-12-01T09:00:00Z');
  const clock = (): number => now;
  const relay = await RelayHome.make(host, `https://home.test/v1/libraries/asking-${crypto.randomUUID().slice(0, 8)}`, clock);
  const owner = await Device.make({ now: clock, memberKind, homes: [{ endpoint: `${relay.base}/`, transport: through(relay.transport()),
    request: async (account: string) => { await relay.start(account, []); return relay.memberRequest(account); } }] });
  await owner.session.create();
  owner.session.stopSync();
  const settle = async (): Promise<void> => {
    for (let n = 0; n < 8; n++) { now += 1000; const ok = await owner.session.syncNow(); await relay.tick(); if (ok && owner.session.homeIssues.length === 0) return; }
    throw new Error(owner.describe());
  };
  await settle(); await settle();
  /** Another browser that asks to join, and what it hears. */
  const asker = async () => {
    const device = await Device.make({ now: clock, homes: [{ endpoint: `${relay.base}/`, transport: relay.transport() }] });
    const account = owner.session.libraryId!;
    const request = await device.session.requestJoin(account);
    const wait = new JoinWait({ home: relay.base, request, transport: relay.transport(), now: clock, changed: () => {},
      join: async () => { await device.session.join(account); return device.session.phase.kind === 'ready'; } });
    await wait.check();
    return { device, request, wait, home: relay.base, transport: relay.transport() };
  };
  const flow = new LibraryFlow(owner.session, { appName: 'Notes' });
  await flow.ownKey();
  return { owner, flow, relay, asker, settle, later: (ms: number) => { now += ms; } };
}

test('Don’t Allow, They Don’t Match and Allow each reach the browser that asked', async () => {
  const { owner, flow, asker, settle, later } = await library();
  const turnedDown = await asker(); later(1000);
  const swapped = await asker(); later(1000);
  const welcome = await asker();
  expect(turnedDown.wait.state).toMatchObject({ kind: 'waiting', inbox: 'kept' });
  await flow.requests.refresh();
  const { rows, read } = flow.state.joinRequests;
  expect(read).toBe('current');
  expect(rows.map(r => [r.id, r.kind, r.reads, r.changes])).toEqual([turnedDown, swapped, welcome].map(a => [glue.account_request_info(a.request).member, 'app', ['notes'], ['notes']]));
  expect(flow.words.joinRequestsNotice(rows)).toBe('3 devices and apps are asking to join your library.');

  await flow.requests.dontAllow(rows[0]!);
  expect(flow.state.notice).toBeUndefined();
  await turnedDown.wait.check();
  expect(turnedDown.wait.state).toMatchObject({ kind: 'declined' });

  // The home carried it, so its check is compared; They Don't Match is told at the home too.
  const second = (await flow.letIn.read(rows[1]!.code, 'relayed'))!;
  expect(second.check).toBe(requestCheck(swapped.request));
  expect(await flow.letIn.allow(second)).toBe(false);
  await flow.letIn.differs(second);
  await swapped.wait.check();
  expect(swapped.wait.state).toMatchObject({ kind: 'declined' });

  const third = (await flow.letIn.confirm((await flow.letIn.read(rows[2]!.code, 'relayed'))!))!;
  expect(await flow.letIn.allow(third)).toBe(true);
  expect(flow.state.joinRequests.rows).toEqual([]);
  await settle();
  await welcome.wait.check();
  expect(welcome.wait.state).toEqual({ kind: 'admitted' });
  await flow.requests.refresh();
  expect(flow.state.joinRequests).toEqual({ rows: [], read: 'current' });
  for (const device of [owner, turnedDown.device, swapped.device, welcome.device]) device.close();
}, 60_000);

test('the home’s word is checked again, a failed read is not an empty list, and Don’t Allow ends a review under way', async () => {
  let change: ((rows: { id: string; request: string }[]) => unknown) | 'offline' | undefined;
  const { owner, flow, asker, later } = await library(home => ({ send: async (request, signal) => {
    if (!request.url.includes('/requests')) return home.send(request, signal);
    if (change === 'offline') throw new HomeTransportError('offline', 'offline');
    const answer = await home.send(request, signal);
    if (!change || request.method !== 'GET') return answer;
    const { requests } = JSON.parse(new TextDecoder().decode(answer.body)) as { requests: { id: string; request: string }[] };
    return { ...answer, body: new TextEncoder().encode(JSON.stringify(change(requests))) };
  } }));
  const real = await asker();
  await flow.requests.refresh();
  const { rows } = flow.state.joinRequests;
  expect(rows.length).toBe(1);

  // Under another ID, or with other words than were signed: left out.
  change = requests => ({ requests: [{ ...requests[0]!, id: 'ab'.repeat(16) }, { ...requests[0]!, request: btoa(atob(requests[0]!.request).replace('"signature":"', '"signature":"AA')) }] });
  await flow.requests.refresh();
  expect(flow.state.joinRequests).toEqual({ rows: [], read: 'current' });
  change = undefined;
  await flow.requests.refresh();
  for (const failing of ['offline' as const, () => ({ nothing: true })]) {
    change = failing;
    await flow.requests.refresh();
    expect(flow.state.joinRequests).toEqual({ rows, read: 'failed' });
  }
  // Nothing was told to the home, so the row stays and the person hears that.
  change = 'offline';
  await flow.requests.dontAllow(rows[0]!);
  expect(flow.state.notice).toEqual({ kind: 'couldNotFinish', cause: 'homeUnreachable' });
  expect(flow.state.joinRequests.rows).toEqual(rows);

  // So does a request turned down in its review.
  change = undefined;
  const refused = (await flow.letIn.read(rows[0]!.code, 'relayed'))!;
  change = 'offline';
  await flow.letIn.refuse(refused);
  expect(flow.state.notice).toEqual({ kind: 'declineNotTold', name: 'Test device' });
  change = undefined;
  const differed = (await flow.letIn.read(rows[0]!.code, 'relayed'))!;
  change = 'offline';
  await flow.letIn.differs(differed);
  expect(flow.state.notice).toMatchObject({ kind: 'checkDiffered', homeNotTold: true });
  expect(flow.state.joinRequests.rows).toEqual(rows);

  change = undefined;
  const asking = (await flow.letIn.read(rows[0]!.code, 'relayed'))!;
  const [confirmed, , allowed] = await Promise.all([flow.letIn.confirm(asking), flow.requests.dontAllow(rows[0]!), flow.letIn.allow(asking)]);
  expect([confirmed, allowed]).toEqual([undefined, false]);
  await real.wait.check();
  expect(real.wait.state).toMatchObject({ kind: 'declined' });
  later(8 * 86_400_000);
  owner.close(); real.device.close();
}, 60_000);

test('Don’t Allow declines the request the person read, never another, and a home that holds none is not an answer', async () => {
  let gone = false, away = false;
  const { owner, flow, asker, later } = await library(home => ({ send: async (request, signal) => {
    if (away) throw new HomeTransportError('offline', 'offline');
    if (!gone || !request.url.endsWith('/decline')) return home.send(request, signal);
    away = true;
    return { status: 404, headers: [], body: new Uint8Array() };
  } }));
  const one = await asker();
  await flow.requests.refresh();
  const [read] = flow.state.joinRequests.rows;
  // The same browser asks anew while the person reads.
  later(60_000);
  const again = await Device.make({ now: () => read!.askedMs + 60_000, member: one.device.member, homes: [{ endpoint: `${one.home}/`, transport: one.transport }] });
  await postRequest(one.home, await again.session.requestJoin(owner.session.libraryId!), one.transport);
  await flow.requests.dontAllow(read!);
  expect(flow.state.notice).toEqual({ kind: 'requestChanged', name: 'Test device' });
  const [now] = flow.state.joinRequests.rows;
  expect([now!.id, now!.code === read!.code]).toEqual([read!.id, false]);

  gone = true;
  await flow.requests.dontAllow(now!);
  expect(flow.state.notice).toEqual({ kind: 'requestNoLongerWaits', name: 'Test device' });
  expect(flow.state.joinRequests).toEqual({ rows: [now!], read: 'failed' });
  gone = away = false;
  await flow.requests.dontAllow(now!);
  expect(flow.state.notice).toBeUndefined();
  expect(flow.state.joinRequests.rows).toEqual([]);
  owner.close(); one.device.close(); again.close();
}, 60_000);

test('an app’s session is told that only a device of the library sees who waits', async () => {
  const { owner, flow } = await library(undefined, glue.AccountMemberKind.App);
  await flow.requests.refresh();
  expect(flow.state.joinRequests).toEqual({ rows: [], read: 'notAllowed' });
  owner.close();
}, 60_000);

test('while the screen shows, the list is followed by the page’s own scheduler', async () => {
  const { owner, flow, asker } = await library();
  const stop = flow.requests.watch(20);
  const one = await asker();
  for (let n = 0; n < 200 && flow.state.joinRequests.rows.length === 0; n++) await new Promise(resolve => setTimeout(resolve, 10));
  expect(flow.state.joinRequests.rows.length).toBe(1);
  owner.session.scheduler.setMode('backgroundIdle');
  expect(owner.session.scheduler.timers).not.toContain('joinRequests');
  stop();
  owner.close(); one.device.close();
}, 60_000);
