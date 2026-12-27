// A short code in place of a scan, over the real relay: the device that types it gets the other's request, compares its
// check like any carried request, and a code that is gone, taken or stopped lets nobody in.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { HomeTransportError, init, LibraryFlow, meetingId, MeetingPlace, requestCheck, ShortCode, type HomeTransport } from '../src/session/index.js';
import { BunRelayHost } from './relay-bun.ts';
import { Device, RelayHome, sleep } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(async () => { await host.stopAll(); });

async function library(through: (home: HomeTransport) => HomeTransport = home => home) {
  let now = Date.parse('2026-12-01T09:00:00Z');
  const clock = (): number => now;
  const relay = await RelayHome.make(host, `https://home.test/v1/libraries/code-${crypto.randomUUID().slice(0, 8)}`, clock);
  const owner = await Device.make({ now: clock, homes: [{ endpoint: `${relay.base}/`, transport: relay.transport(),
    request: async (account: string) => { await relay.start(account, []); return relay.memberRequest(account); } }] });
  await owner.session.create();
  owner.session.stopSync();
  for (let n = 0; n < 4; n++) { now += 1000; await owner.session.syncNow(); await relay.tick(); }
  const flow = new LibraryFlow(owner.session, { appName: 'Notes', transport: through(relay.originTransport()) });
  const place = new MeetingPlace(relay.base, relay.originTransport());
  const shows = async (label = 'Notes on the web') => { const code = new ShortCode(place, label, clock); await code.open(); return code; };
  const text = (code: ShortCode): string => { if (code.state.kind !== 'shown') throw new Error(code.state.kind); return code.state.code; };
  return { owner, flow, relay, place, clock, shows, text, later: (ms: number) => { now += ms; } };
}

test('a code names one meeting however it is typed', async () => {
  const id = 'b11a5838f29805775244817e69ae2ef92d3e29bf6df785508878904151163279'; // core `inbox::meeting_id("K7Q4-MP2X")`
  for (const typed of ['K7Q4-MP2X', 'k7q4mp2x', ' K7Q4 MP2X ']) expect(await meetingId(typed)).toBe(id);
  expect(await meetingId('OIL0-0000')).toBe((await meetingId('0110-0000'))!);
  for (const no of ['K7Q4', 'K7Q4-MP2U', 'K7Q4-MP2ß', 'K7Q4/MP2X', 'K'.repeat(17)]) expect(await meetingId(no)).toBeUndefined();
});

test('the device that types the code gets the other’s request, and lets it in after the check', async () => {
  const { owner, flow, relay, place, clock, shows, text } = await library();
  const code = await shows();
  const entering = flow.letIn.enterCode(text(code).toLowerCase());
  for (let n = 0; n < 200 && !flow.state.awaitingCodeFrom; n++) await sleep(10);
  expect(flow.state.awaitingCodeFrom).toBe('Notes on the web');
  await code.look();
  expect(code.state).toEqual({ kind: 'answered', library: { libraryId: owner.session.libraryId!, home: relay.base }, from: 'Test device' });
  const browser = await Device.make({ now: clock, homes: [{ endpoint: relay.base, transport: relay.transport() }] });
  const request = await browser.session.requestJoin(owner.session.libraryId!);
  await place.deliver(code.id!, request);
  const asking = (await entering)!;
  expect(asking).toMatchObject({ comparesCheck: true, check: requestCheck(request) });
  expect(flow.state.awaitingCodeFrom).toBeUndefined();
  expect(await flow.letIn.allow(asking)).toBe(false);
  expect(owner.session.members.some(m => m.id === asking.id)).toBe(false);
  expect(await flow.letIn.allow((await flow.letIn.confirm(asking))!)).toBe(true);
  expect(owner.session.members.some(m => m.id === asking.id)).toBe(true);
  // The other side only asks whether it was let in until its own person has compared the check: nothing is kept or opened.
  const account = owner.session.libraryId!;
  expect(await browser.session.wasLetIn(account)).toBe(true);
  expect(browser.medium.listing()).toEqual([]);
  expect([browser.session.libraryId, browser.session.hasUsableContent]).toEqual([undefined, false]);
  expect(await browser.session.join(account)).toBe(true);
  owner.close(); browser.close();
}, 60_000);

test('an answer names a library at any address a home can have, and nothing else', async () => {
  const id = 'ab'.repeat(32), answered = async (home: string) => {
    const place = new MeetingPlace('https://home.test', { send: async request => ({ status: request.method === 'PUT' ? 201 : 200, headers: [],
      body: new TextEncoder().encode(JSON.stringify({ label: 'Web', endsMs: 600_000, ...(request.method === 'GET' ? { answer: { account: id, home, from: 'Phone' } } : {}) })) }) });
    const code = new ShortCode(place, 'Web', () => 0);
    await code.open(); await code.look();
    return code.state;
  };
  for (const home of ['https://10.1/v1/accounts/x', 'https://nas.1:8443/V1/Not_Plain~1'])
    expect(await answered(home)).toEqual({ kind: 'answered', library: { libraryId: id, home }, from: 'Phone' });
  for (const home of ['http://127.0.0.1:9999', 'https://h\u00f6me.example']) expect(await answered(home)).toEqual({ kind: 'ended' });
});

test('a code ends after ten minutes, whatever later end the home gives', async () => {
  const { owner, flow, clock, later } = await library(home => ({ send: async (request, signal) => {
    const answer = await home.send(request, signal);
    if (!request.url.includes('/v1/meetings/') || answer.status >= 300) return answer;
    const said = JSON.parse(new TextDecoder().decode(answer.body)) as object;
    return { ...answer, body: new TextEncoder().encode(JSON.stringify({ ...said, endsMs: clock() + 86_400_000 })) };
  } }));
  const code = new ShortCode(flow.meetingPlace!, 'Notes on the web', clock), opened = clock();
  await code.open();
  if (code.state.kind !== 'shown') throw new Error(code.state.kind);
  expect(code.state.endsMs).toBe(opened + 10 * 60_000);
  const entering = flow.letIn.enterCode(code.state.code);
  for (let n = 0; n < 200 && !flow.state.awaitingCodeFrom; n++) await sleep(10);
  later(10 * 60_000);
  expect(await entering).toBeUndefined();
  expect(flow.state.letInProblem).toEqual({ kind: 'codeNotFound' });
  owner.close();
}, 60_000);

test('a code that nobody shows, was answered, or ended says so, and one that is given up closes', async () => {
  let offline = false;
  const { owner, flow, place, shows, text, later } = await library(home => ({ send: (request, signal) => {
    if (offline) throw new HomeTransportError('offline', 'offline');
    return home.send(request, signal);
  } }));
  const problem = async (typed: string) => { expect(await flow.letIn.enterCode(typed)).toBeUndefined(); return flow.state.letInProblem; };
  expect(await problem('K7Q4')).toEqual({ kind: 'codeNotFound' });
  expect(await problem('K7Q4-MP2X')).toEqual({ kind: 'codeNotFound' });
  const taken = await shows();
  await place.answer(taken.id!, { account: 'ab'.repeat(32), home: 'https://other.example' }, 'Someone');
  expect(await problem(text(taken))).toEqual({ kind: 'codeNotFound' });
  offline = true;
  expect(await problem(text(taken))).toEqual({ kind: 'cannotReachHome' });
  offline = false;

  const givenUp = await shows();
  const stop = new AbortController();
  const entering = flow.letIn.enterCode(text(givenUp), stop.signal);
  for (let n = 0; n < 200 && !flow.state.awaitingCodeFrom; n++) await sleep(10);
  stop.abort();
  expect(await entering).toBeUndefined();
  expect(flow.state).toMatchObject({ awaitingCodeFrom: undefined, letInProblem: undefined });
  for (let n = 0; n < 100 && await place.read(givenUp.id!).then(() => true, () => false); n++) await sleep(10);
  await givenUp.look();
  expect(givenUp.state).toEqual({ kind: 'ended' });

  const late = await shows();
  later(10 * 60_000);
  await late.look();
  expect(late.state).toEqual({ kind: 'ended' });
  owner.close();
}, 60_000);
