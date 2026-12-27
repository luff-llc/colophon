// What the last sync came to, over the real relay: a refused write is no sync, a full home says that it is full, a home that
// answers but can't serve isn't "offline", and each line says since when.
import { afterAll, beforeAll, expect, test } from 'bun:test';
import { glue, type HomeAnswer, type HomeRequest, HomeTransportError, init, LibraryFlow, type SessionState } from '../src/session/index.js';
import type { ExchangeFault } from '../src/session/records.js';
import { librarySyncStatus } from '../src/session/sync-status.js';
import { flowLibrary } from './flow-library.ts';
import { BunRelayHost } from './relay-bun.ts';
import { Device } from './support.ts';

const host = new BunRelayHost();
beforeAll(async () => { await init(); });
afterAll(() => host.stopAll());

test('the sync status names what is wrong, and the last sync keeps its time until one works again', async () => {
  const { owner, homes, flowOf, settle } = await flowLibrary(host);
  const { session } = owner, transport = homes[0]!.transport, real = transport.send;
  let home: (request: HomeRequest) => HomeAnswer | undefined = () => undefined;
  transport.send = async (request, signal) => home(request) ?? real(request, signal);
  const flow = await flowOf(owner);
  const says = (status: number, result?: string, headers: HomeAnswer['headers'] = []): HomeAnswer => ({ status, headers, body: new TextEncoder().encode(result === undefined ? '' : JSON.stringify({ result })) });
  const writes = (answer: HomeAnswer) => (request: HomeRequest) => request.method === 'PUT' ? answer : undefined;
  let n = 0;
  /** Writes something and syncs: the status, and whether the time of the last sync moved. */
  const sync = async () => {
    await session.perform({ namespace: 'notes', kind: 'note.put', payloadJson: JSON.stringify({ id: `n${++n}`, text: 'x' }) }, session.observedRevision);
    const before = session.state.lastSyncedMs;
    await Bun.sleep(2);
    await session.syncNow();
    const { lastMs, ...status } = flow.syncStatus as { kind: string; lastMs?: number };
    expect(lastMs).toBe(session.state.lastSyncedMs);
    return [status, session.state.lastSyncedMs !== before];
  };
  expect(await sync()).toEqual([{ kind: 'synced' }, true]);
  expect(flow.words.syncLine(flow.syncStatus)).toBe('Synced just now');
  expect(flow.words.rowStatus(flow.syncStatus, flow.homeName)).toBe('Kept at home.test');

  home = writes(says(507, 'refused:overQuota'));
  expect(await sync()).toEqual([{ kind: 'refused', refusal: 'homeFull' }, false]);
  expect(flow.words.rowStatus(flow.syncStatus, flow.homeName)).toBe('Home full');
  expect(/^Not synced since .+\. Your home is full, so new changes stay on this browser only\./.test(flow.words.syncLine(flow.syncStatus)!)).toBe(true);
  home = writes(says(402, 'refused:noEntitlement'));
  expect(await sync()).toEqual([{ kind: 'refused', refusal: 'notPaidFor' }, false]);
  home = writes(says(409, 'refused:somethingNew'));
  expect(await sync()).toEqual([{ kind: 'refused', refusal: 'other' }, false]);

  // It answers, but can't serve: named, bare, and only for the writes.
  for (const answer of [() => says(503, 'unavailable'), () => says(500), writes(says(502))]) {
    home = answer;
    expect(await sync()).toEqual([{ kind: 'homeUnavailable' }, false]);
  }
  expect(flow.words.syncLine(flow.syncStatus)).toContain('Your home isn’t working right now.');
  home = () => { throw new HomeTransportError('offline', 'no network'); };
  expect(await sync()).toEqual([{ kind: 'offline' }, false]);
  expect(flow.words.syncLine(flow.syncStatus)).toContain('until your home answers');
  // While it asks again it still says what the last answer was.
  const asking = session.syncNow();
  let during: string | undefined;
  const stop = flow.subscribe(() => { if (session.state.syncState.kind === 'syncing') during ??= flow.syncStatus.kind; });
  await asking; stop();
  expect(during).toBe('offline');

  home = writes(says(403));
  expect(await sync()).toEqual([{ kind: 'notAccepted' }, false]);

  home = () => undefined;
  await settle(owner);
  expect(await sync()).toEqual([{ kind: 'synced' }, true]);
  await flow.close(); owner.close();
});

test('it is synced only after an exchange that finished with nothing left', async () => {
  const { owner, homes, flowOf } = await flowLibrary(host);
  const { session } = owner, flow = await flowOf(owner), lastMs = Date.now(), real = session.state, home = 'home';
  const at = (change: Partial<SessionState>) => librarySyncStatus({ ...real, homeIssues: [], homeFaults: [], settledSyncState: { kind: 'idle' }, lastSyncedMs: lastMs, ...change }, true);
  expect(at({})).toEqual({ kind: 'synced', lastMs });
  // Opened, and its home hasn't answered yet.
  const reopened = await Device.make({ medium: owner.medium, member: owner.member, homes: [{ endpoint: homes[0]!.endpoint, transport: { send: () => new Promise<HomeAnswer>(() => {}) } }] });
  await reopened.session.restore();
  const there = new LibraryFlow(reopened.session, { appName: 'Notes' });
  expect(there.syncStatus).toEqual({ kind: 'notYet' });
  expect(at({ lastSyncedMs: undefined })).toEqual({ kind: 'notYet' });
  expect([there.words.rowStatus(there.syncStatus, 'home.test'), there.words.syncLine(there.syncStatus)])
    .toEqual(['Not synced yet', 'Not synced yet since you opened Notes. Changes stay on this browser until it has.']);
  // A stopped library asks no home any more: what the last exchange met is no reason.
  const unreached = [{ home, problem: { kind: 'offline' as const } }];
  expect(at({ homeIssues: unreached }).kind).toBe('offline');
  expect(at({ settledSyncState: { kind: 'disabled' }, homeIssues: unreached })).toEqual({ kind: 'updateNeeded', lastMs });
  expect(at({ phase: { kind: 'stopped', seq: 1 }, homeIssues: unreached })).toEqual({ kind: 'updateNeeded', lastMs });
  expect(at({ homeIssues: [{ home, problem: { kind: 'stillWaiting' } }] })).toEqual({ kind: 'unfinished', lastMs });
  expect(at({ homeFaults: [{ home, fault: { kind: glue.ExchangeFaultKind.Malformed } as ExchangeFault }] })).toEqual({ kind: 'unfinished', lastMs });
  expect(flow.words.syncLine({ kind: 'unfinished', lastMs })).toContain('The last sync didn’t finish');
  await flow.close(); await there.close(); owner.close(); reopened.close();
});

test('a library with no home is on this browser only, whatever its last sync state', async () => {
  const device = await Device.make(), flow = new LibraryFlow(device.session, { appName: 'Notes' });
  await device.session.create(); device.session.stopSync();
  expect(flow.syncStatus).toEqual({ kind: 'deviceOnly' });
  expect(flow.words.rowStatus(flow.syncStatus, flow.homeName)).toBe('On this browser only');
  expect(flow.words.syncLine(flow.syncStatus)).toBeUndefined();
  await flow.close(); device.close();
});
