// Why a library can't be opened: each reason by its own name, from the errors and phases a session really gives, and only a
// home that doesn't answer or can't serve now is tried again by itself.
import { beforeAll, expect, test } from 'bun:test';
import { canLeave, init, LibraryFlowWords, libraryProblem, MemoryMedium, problemFor, StorageError, triesAgain, type HomeAnswer, type SessionState } from '../src/session/index.js';
import { Device } from './support.ts';

beforeAll(async () => { await init(); });
const words = new LibraryFlowWords('Notes', 'browser');

test('what the home answers for the library is told apart: gone, busy, no answer, refused', async () => {
  let answer: () => HomeAnswer = () => ({ status: 404, headers: [], body: new Uint8Array() });
  const account = 'ab'.repeat(32);
  const device = await Device.make({ homes: [{ endpoint: `https://home.example/v1/libraries/${account}`, transport: { send: async () => answer() } }], createWithoutHome: false });
  await device.session.restore(); device.session.stopSync();
  await device.session.requestJoin(account, [{ namespace: 'notes', access: 'write' }]);
  const problem = async () => problemFor(await device.session.join(account).then(() => { throw new Error('let in'); }, error => error));
  expect(await problem()).toEqual({ kind: 'homeGone' });
  answer = () => ({ status: 503, headers: [], body: new Uint8Array() });
  expect(await problem()).toEqual({ kind: 'homeBusy' });
  answer = () => ({ status: 429, headers: [{ name: 'Retry-After', value: '60' }], body: new Uint8Array() });
  const busy = await problem();
  expect(busy.kind === 'homeBusy' && busy.retryAtMs !== undefined).toBe(true);
  expect(/^Notes tries again by itself (at|on) /.test(words.cannotOpen(busy).lines[0]!)).toBe(true);
  answer = () => { throw new TypeError('Failed to fetch'); };
  expect(await problem()).toEqual({ kind: 'unreachable' });
  // A refusal by name is no missing library: leaving is offered, but not because the home lost it.
  answer = () => ({ status: 403, headers: [], body: new TextEncoder().encode('{"result":"refused:closed"}') });
  expect(await problem()).toEqual({ kind: 'other' });
  expect((['homeGone', 'homeBusy', 'unreachable', 'other', 'updateRequired', 'keysUnavailable', 'deviceFull'] as const).map(kind => [kind, canLeave({ kind }), triesAgain({ kind })])).toEqual([
    ['homeGone', true, false], ['homeBusy', false, true], ['unreachable', false, true], ['other', true, false], ['updateRequired', false, false], ['keysUnavailable', false, false], ['deviceFull', false, false]]);
  device.close();
});

test('a store with no room says that this browser is full, never that the home can’t be reached', async () => {
  const medium = new MemoryMedium();
  const device = await Device.make({ medium });
  await device.session.create(); device.session.stopSync();
  medium.write = async () => { throw StorageError.limitExceeded(); };
  await device.session.perform({ namespace: 'notes', kind: 'note.put', payloadJson: '{"id":"a","text":"a"}' }, device.session.observedRevision).catch(() => {});
  expect(device.session.phase).toEqual({ kind: 'retry', full: true });
  expect(libraryProblem(device.session.state)).toEqual({ kind: 'deviceFull' });
  expect(words.cannotOpen({ kind: 'deviceFull' }).title).toBe('This browser is full');
  device.close();
});

test('each phase that keeps the library shut has its reason, and the ones with a screen of their own have none', async () => {
  const device = await Device.make();
  await device.session.create(); device.session.stopSync();
  const now = Date.now(), at = (change: Partial<SessionState>) => libraryProblem({ ...device.session.state, ...change }, now);
  expect(at({ phase: { kind: 'updateRequired' } })).toEqual({ kind: 'updateRequired' });
  expect(at({ phase: { kind: 'failed', failure: { kind: 'keysUnavailable', detail: 'x' } } })).toEqual({ kind: 'keysUnavailable' });
  expect(at({ phase: { kind: 'retry' } })).toEqual({ kind: 'other' });
  expect(at({ testLibraryEndsMs: now - 1 })).toEqual({ kind: 'testLibraryEnded', endedMs: now - 1 });
  expect(at({ phase: { kind: 'waitingForDownload' }, settledSyncState: { kind: 'offline', reason: '' } })).toEqual({ kind: 'unreachable' });
  for (const kind of ['opening', 'locked', 'denied', 'waitingForApproval', 'waitingForDownload'] as const) expect(at({ phase: { kind } })).toBeUndefined();
  device.close();
});
