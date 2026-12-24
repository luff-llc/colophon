// A change that would leave someone behind waits for the person. The engine here is a stand-in that answers what each
// test sets: a library made by this build leaves nobody behind, so the real one never says so.
import { expect, test } from 'bun:test';
import { CANNOT_FOLLOW_MS, gateContent, KeyCustody, LeavesBehindError, SessionError, type LeftBehind } from '../src/session/index.js';
import { ColophonEngine } from '../src/session/engine.js';
import { glue } from '../src/session/wasm.js';

const row = (id: string): LeftBehind => ({ id, label: `Name ${id}`, app: 'Taupe', version: '1.0', lastMs: 5 });

class FakeEngine {
  finished = 0;
  constructor(public left: LeftBehind[]) {}
  left_behind_json(): string { return JSON.stringify(this.left); }
  finish(action: FakeAction): { stores: never[] } {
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

test('getting no further is said only after an hour', () => {
  const at = (since?: number) => gateContent({ phase: { kind: 'ready' }, cannotFollowSinceMs: since }, true, 10 * CANNOT_FOLLOW_MS);
  expect(at()).toEqual({ kind: 'content', actions: [] });
  expect(at(9 * CANNOT_FOLLOW_MS + 1)).toEqual({ kind: 'content', actions: [] });
  const shown = at(9 * CANNOT_FOLLOW_MS);
  expect(shown.kind === 'content' && shown.status).toContain('Update the app');
});
