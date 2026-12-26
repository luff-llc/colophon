// A change that would leave someone behind waits for the person. The engine here is a stand-in that answers what each
// test sets: a library made by this build leaves nobody behind, so the real one never says so.
import { beforeAll, expect, test } from 'bun:test';
import {
  CANNOT_FOLLOW_MS, gateContent, HomeNeedsUpdateError, HomeTransportError, init, KeyCustody, LeavesBehindError, SessionError, type HomeAnswer, type LeftBehind,
} from '../src/session/index.js';
import { ColophonEngine } from '../src/session/engine.js';
import { glue, makeFault } from '../src/session/wasm.js';
import { Device } from './support.ts';

beforeAll(async () => { await init(); });

const row = (id: string): LeftBehind => ({ id, label: `Name ${id}`, app: 'Taupe', version: '1.0', lastMs: 5 });

class FakeEngine {
  finished = 0;
  /** The home that can't read the write. `late`: known only once it is finished. */
  home: string | undefined;
  late: string | undefined;
  constructor(public left: LeftBehind[]) {}
  left_behind_json(): string { return JSON.stringify(this.left); }
  home_behind(): string | undefined { return this.home; }
  /** The homes this engine still has. */
  kept: string[] = [];
  homes(): { id: string; label: string }[] { return this.kept.map(id => ({ id, label: `Name ${id}` })); }
  finish(action: FakeAction): { stores: never[] } {
    if (this.late) throw makeFault('Unavailable', 'unavailable', this.late);
    if (this.left.length > 0 && !action.chosen) throw new Error('the core refuses this');
    this.finished++;
    return { stores: [] };
  }
}
class FakeAction {
  chosen = false;
  denial(): undefined { return undefined; }
  prf_requests(): never[] { return []; }
  steps(): never[] { return []; }
  leave_behind(): void { this.chosen = true; }
  free(): void {}
}
// `ColophonEngine` holds the wasm engine privately; the stand-in goes in the same way `open` puts the real one there.
const lane = (engine: FakeEngine): ColophonEngine =>
  new (ColophonEngine as unknown as new (account: string, identity: unknown, engine: unknown) => ColophonEngine)('library', { kind: 'member', id: 'me' }, engine);
const run = async (on: ColophonEngine): Promise<unknown> => on.execute(await KeyCustody.of([]), () => new FakeAction() as unknown as glue.AccountAction);
const refusal = async (on: ColophonEngine): Promise<LeavesBehindError> => {
  const error = await run(on).then(() => undefined, (e: unknown) => e);
  expect(error).toBeInstanceOf(LeavesBehindError);
  expect(error).toBeInstanceOf(SessionError);
  return error as LeavesBehindError;
};

test('a write that leaves someone behind names them and changes nothing; the person’s word lets it through', async () => {
  const engine = new FakeEngine([row('a')]);
  const on = lane(engine);
  const refused = await refusal(on);
  expect(refused.who).toEqual([row('a')]);
  expect(engine.finished).toBe(0);
  on.chosen = refused.who;
  await run(on);
  expect(engine.finished).toBe(1);
  // Someone the person was not shown still stops it.
  engine.left = [row('a'), row('b')];
  expect((await refusal(on)).who.map(w => w.id)).toEqual(['a', 'b']);
  expect(engine.finished).toBe(1);
});

test('an owner engine asks the device’s own engine, which has the homes’ word', async () => {
  const owner = new FakeEngine([row('a')]), device = new FakeEngine([]);
  const on = lane(owner);
  on.follower = lane(device);
  await run(on);
  expect(owner.finished).toBe(1);
  device.left = [row('b')];
  expect((await refusal(on)).who.map(w => w.id)).toEqual(['b']);
  expect(owner.finished).toBe(1);
});

test('a home the owner engine already let go holds nothing up, though the device’s own engine hasn’t heard', async () => {
  const owner = new FakeEngine([]), device = new FakeEngine([{ ...row('attic'), home: true }]);
  const on = lane(owner);
  on.follower = lane(device);
  owner.kept = ['attic'];
  expect((await refusal(on)).who.map(w => w.id)).toEqual(['attic']);
  owner.kept = ['cellar'];
  await run(on);
  device.left = [];
  device.home = 'Name attic';
  await run(on);
  expect(owner.finished).toBe(2);
  owner.kept = ['attic'];
  await expect(run(on)).rejects.toBeInstanceOf(HomeNeedsUpdateError);
});

test('a home that can’t read a write stops it, and no choice of the person’s passes that', async () => {
  const engine = new FakeEngine([]);
  const on = lane(engine);
  engine.home = 'Attic';
  on.chosen = [row('a')];
  const refused = await run(on).then(() => undefined, (e: unknown) => e);
  expect(refused).toBeInstanceOf(HomeNeedsUpdateError);
  expect(refused).toMatchObject({ code: 'homeNeedsUpdate', home: 'Attic' });
  expect((refused as Error).message).toContain('This home needs an update first: Attic');
  engine.home = undefined;
  engine.late = "homeNeedsUpdate: Attic can't read this change until it is updated";
  await expect(run(on)).rejects.toMatchObject({ code: 'homeNeedsUpdate', home: 'Attic' });
  expect(engine.finished).toBe(0);
});

test('no library is made at a home that is too old for it', async () => {
  const newest = glue.account_reads_of(glue.account_reads_header('', ''));
  const asked: string[] = [];
  let answer: (() => HomeAnswer) | undefined;
  let requests = 0;
  const device = await Device.make({ homes: [{
    endpoint: 'https://attic.test/v1/libraries/slot/', label: 'Attic',
    transport: { send: async request => {
      asked.push(`${request.method} ${request.url} ${request.headers.length}`);
      if (!answer) throw new HomeTransportError('offline', 'no network');
      return answer();
    } },
    request: async () => { requests++; throw new Error('provisioning'); },
  }] });
  const saying = (value?: string) => (): HomeAnswer => ({ status: 404, headers: value === undefined ? [] : [{ name: 'colophon-reads', value }], body: new Uint8Array() });
  try {
    for (const says of [undefined, String(newest - 1), 'junk']) {
      answer = saying(says);
      await expect(device.session.worker.create()).rejects.toMatchObject({ code: 'homeNeedsUpdate', home: 'Attic' });
    }
    expect(asked[0]).toBe('GET https://attic.test/v1/libraries/slot/head 0');
    expect([requests, device.medium.listing().length]).toEqual([0, 0]);
    // The person is told, and nothing is half made.
    await device.session.create();
    expect(device.session.lastError).toContain('This home needs an update first: Attic');
    expect(device.session.state.setupPending).toBe(false);
    // One that can’t be reached is met as before: by its request.
    answer = undefined;
    await expect(device.session.worker.create()).rejects.toThrow('provisioning');
    expect(requests).toBe(1);
    // The setup that stopped there asks again before it goes on.
    answer = saying();
    await expect(device.session.worker.create()).rejects.toMatchObject({ code: 'homeNeedsUpdate' });
    expect(requests).toBe(1);
    answer = saying(`${newest}; Home/1`);
    await expect(device.session.worker.create()).rejects.toThrow('provisioning');
    expect(requests).toBe(2);
  } finally { device.close(); }
});

test('getting no further is said only after an hour', () => {
  const at = (since?: number) => gateContent({ phase: { kind: 'ready' }, cannotFollowSinceMs: since }, true, 10 * CANNOT_FOLLOW_MS);
  expect(at()).toEqual({ kind: 'content', actions: [] });
  expect(at(9 * CANNOT_FOLLOW_MS + 1)).toEqual({ kind: 'content', actions: [] });
  const shown = at(9 * CANNOT_FOLLOW_MS);
  expect(shown.kind === 'content' && shown.status).toContain('Update the app');
});
