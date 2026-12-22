// The now-playing adapter against a fake machine and a fake cell host: that it delivers every input the contract
// (docs/now-playing-core.md §3) lists, in order, carries out every effect (§4) in order without dropping one, runs all
// machine calls on one serial queue, and does the platform work (timer, provider, cancellation, life cycle). What the
// machine decides is tested in the listening crate's suite (crates/colophon-listening/tests/v06_now_playing_machine.rs); the
// adapter and the real machine together run in now-playing-session.test.ts.
import { beforeAll, describe, expect, test } from 'bun:test';
import { init } from '../src/session/index.js';
import { attachNowPlayingLifecycle, NowPlayingCodingError, type NowPlayingRequestOutcome } from '../src/listening/index.js';
import { FakeCore, fx, ME, OTHER, rig, settle, VIEW, type Input } from './now-playing-fakes.ts';

beforeAll(async () => { await init(); });
const playing = { episode: 'ep-1', show: 'show-1', positionMs: 1_000, playing: true };

describe('the now-playing adapter', () => {
  test('nothing before the open\'s join reaches the machine; then opened, and every step\'s view before its events, in order', async () => {
    const core = new FakeCore();
    const r = await rig({}, { core, join: false });
    r.host.report({ type: 'step', view: VIEW });
    r.host.report({ type: 'session', event: { event: 'holderChanged' }, json: '{"event":"holderChanged"}' });
    expect(core.names).toEqual([]);
    const state = new Uint8Array([1, 2]);
    r.host.joined({ ...VIEW, holder: OTHER }, '{"claim":null}', state);
    r.host.report({ type: 'step', view: { ...VIEW, holder: ME, isHolder: true } });
    r.host.report({ type: 'session', event: { event: 'becameHolder' }, json: '{"event":"becameHolder","raw":1}' });
    r.host.report({ type: 'session', event: { event: 'message' }, json: '{"event":"message"}' });
    r.host.report({ type: 'failed', reason: 'superseded' });
    await settle();
    expect(core.inputs).toEqual([
      { name: 'opened', args: [{ holder: OTHER, ...VIEW }, '{"claim":null}', state] },
      { name: 'cell_view', args: [{ holder: ME, ...VIEW, isHolder: true }] },
      { name: 'cell_event', args: ['{"event":"becameHolder","raw":1}'] },
      { name: 'cell_event', args: ['{"event":"message"}'] },
      { name: 'cell_failed', args: ['superseded'] },
    ]);
  });

  test('a join the host reports before the open returns is delivered once the host is in hand, so its commands reach it', async () => {
    const core = new FakeCore();
    core.respond = i => i.name === 'opened' ? { effects: [fx.cell(1, { command: 'presence', payload: 'eA==' })] } : undefined;
    const r = await rig({}, { core });
    expect(r.host.commands.map(c => c.name)).toEqual(['presence']);
    await settle();
    expect(core.named('command_result')).toEqual([{ name: 'command_result', args: [1, undefined] }]);
  });

  test('a cell that cannot be opened is reported: not entitled, or why', async () => {
    const denied = await rig({}, { openError: Object.assign(new Error('no'), { code: 'denied:notGranted' }) });
    expect(denied.core.named('open_failed')[0]?.args[0]).toBe(true);
    const broken = await rig({}, { makeError: new Error('no store') });
    expect(broken.core.named('open_failed')[0]?.args).toEqual([false, 'Error: no store']);
  });

  test('effects are finished in order: each command is awaited, its result is the next input, and nothing passes it', async () => {
    const core = new FakeCore();
    const order: string[] = [];
    core.respond = i => i.name === 'cell_event' && i.args[0] === '{"event":"askReceived"}'
      ? { effects: [fx.pause({ kind: 'passed', to: { id: OTHER, isThisDevice: false } }), fx.cell(7, { command: 'publish', id: 'x', payload: 'eA==' }),
        fx.cell(8, { command: 'pass', to: OTHER, snapshot: 'eA==' }), fx.passFailed(OTHER, 'nope'), fx.otherState(OTHER), fx.availability({ kind: 'available' })] } : undefined;
    const r = await rig({}, { core });
    r.host.auto = false;
    r.session.on(e => order.push(`${e.type}@${r.host.commands.length}`));
    r.host.report({ type: 'session', event: { event: 'askReceived' }, json: '{"event":"askReceived"}' });
    await settle();
    // The pause, then the publish, and nothing after it until the publish has finished.
    expect([order, r.host.commands.map(c => c.name)]).toEqual([['pause@0'], ['publish']]);
    // Inputs that arrive meanwhile wait behind the step being carried out.
    r.host.report({ type: 'step', view: VIEW });
    r.session.update({ episode: 'ep-1', show: 'show-1', positionMs: 1, playing: true });
    await settle();
    expect(core.names.filter(n => n === 'cell_view' || n === 'update' || n === 'command_result')).toEqual([]);
    r.host.commands[0]!.resolve();
    await settle();
    expect(r.host.commands.map(c => c.name)).toEqual(['publish', 'pass']);
    r.host.commands[1]!.reject(Object.assign(new Error('refused'), { code: 'session:notAsked' }));
    await settle();
    expect(order).toEqual(['pause@0', 'passFailed@2', 'otherState@2', 'availabilityChanged@2']);
    // The step's command results come first, in order, then what was queued, in its order.
    const names = core.inputs.slice(core.inputs.findIndex(i => i.name === 'cell_event')).map(i => i.name === 'command_result' ? `result:${String(i.args[0])}:${String(i.args[1])}` : i.name);
    expect(names).toEqual(['cell_event', 'result:7:undefined', 'result:8:session:notAsked', 'cell_view', 'update']);
  });

  test('a command the host never settles fails at the host\'s bound: the machine hears the failed command, then the failed cell', async () => {
    const core = new FakeCore();
    core.respond = i => i.name === 'cell_event' ? { effects: [fx.cell(3, { command: 'publish', id: 'x', payload: 'eA==' })] } : undefined;
    const r = await rig({}, { core, join: false });
    r.host.auto = false;
    r.host.commandTimeoutMs = 5_000;
    r.host.joined();
    await settle();
    r.host.report({ type: 'session', event: { event: 'x' }, json: '{}' });
    await settle();
    r.host.report({ type: 'step', view: VIEW });
    await r.clock.advance(4_999);
    expect(core.named('command_result').length).toBe(0);
    await r.clock.advance(1);
    const tail = core.inputs.slice(core.inputs.findIndex(i => i.name === 'cell_event')).map(i => [i.name, ...i.args]);
    expect(tail.slice(0, 3)).toEqual([['cell_event', '{}'], ['command_result', 3, 'timeout'], ['cell_failed', 'commandTimeout']]);
    // The host was closed, so the late command cannot run; its reports no longer arrive.
    expect(r.host.closed).toBe(1);
  });

  test('inputs that pile up behind a command that does not finish: the session says overloaded and closes; then nothing more', async () => {
    const core = new FakeCore();
    core.respond = i => i.name === 'cell_event' ? { effects: [fx.cell(3, { command: 'publish', id: 'x', payload: 'eA==' })] }
      : i.name === 'close' ? { effects: [fx.pause({ kind: 'ended' }), fx.close()] } : undefined;
    const r = await rig({}, { core });
    r.host.auto = false;
    r.host.report({ type: 'session', event: { event: 'x' }, json: '{}' });
    await settle();
    for (let n = 0; n < 1_100; n++) r.session.update({ episode: 'ep-1', show: 'show-1', positionMs: n, playing: true });
    await settle();
    const overloaded = r.events.filter(e => e.type === 'overloaded');
    expect(overloaded.length).toBe(1);
    expect(overloaded[0]?.type === 'overloaded' && overloaded[0].queued).toBe(1_024);
    expect([core.named('close').length, core.named('update').length, r.events.some(e => e.type === 'pause')]).toEqual([1, 0, true]);
    expect(await r.session.requestPlayback()).toEqual({ kind: 'playLocally', reason: { kind: 'closed' } });
    r.session.close();
    expect(core.named('close').length).toBe(1);
  });

  test('a request answered play after a slow publish is answered only once the publish has finished', async () => {
    const core = new FakeCore();
    core.respond = i => i.name === 'request_playback'
      ? { effects: [fx.cell(1, { command: 'publish', id: 'x', payload: 'eA==' }), fx.resolved(1, { kind: 'play' })], request: 1n } : undefined;
    const r = await rig({}, { core });
    r.host.auto = false;
    let answered = false;
    const outcome = r.session.requestPlayback().then(o => { answered = true; return o; });
    await settle();
    expect([answered, r.host.commands.length]).toEqual([false, 1]);
    r.host.commands[0]!.resolve();
    expect(await outcome).toEqual({ kind: 'play' });
    expect(core.names.indexOf('command_result')).toBeGreaterThan(core.names.indexOf('request_playback'));
  });

  test('once the machine closes, queued inputs never reach it, and what their callers await is settled', async () => {
    const core = new FakeCore();
    core.respond = i => i.name === 'cell_event' ? { effects: [fx.pause({ kind: 'ended' }), fx.close()] } : undefined;
    const r = await rig({}, { core });
    let asked: Promise<unknown> | undefined;
    r.session.on(e => {
      if (e.type !== 'pause') return;
      // From inside the pause: both are queued behind the step that closes.
      r.session.update({ episode: 'ep-1', show: 'show-1', positionMs: 1, playing: false });
      asked = r.session.requestPlayback();
    });
    r.host.report({ type: 'session', event: { event: 'x' }, json: '{}' });
    await settle();
    expect(core.names.filter(n => n === 'update' || n === 'request_playback')).toEqual([]);
    expect(await asked).toEqual({ kind: 'playLocally', reason: { kind: 'closed' } });
  });

  test('a provider that never answers is let go at the deadline; one that calls back into the session runs after its answer', async () => {
    const core = new FakeCore();
    core.respond = i => i.name === 'cell_event' ? { effects: [fx.pause({ kind: 'ended' }), fx.read(4, 10_500)] } : undefined;
    const r = await rig({ positionProvider: () => new Promise(() => {}) }, { core });
    r.host.report({ type: 'session', event: { event: 'askReceived' }, json: '{}' });
    r.host.report({ type: 'step', view: VIEW });
    await settle();
    expect(core.named('cell_view').length).toBe(0);
    await r.clock.advance(500);
    // Nothing answers for the reading; the queued input goes on.
    expect([core.inputs.some(i => i.name.startsWith('position_')), core.named('cell_view').length]).toEqual([false, 1]);
    // Re-entrant: the provider reports an update; its own answer comes first.
    const c2 = new FakeCore();
    c2.respond = i => i.name === 'cell_event' ? { effects: [fx.pause({ kind: 'ended' }), fx.read(5, 99_999)] } : undefined;
    let session: { update(p: { episode: string; show: string; positionMs: number; playing: boolean }): void } | undefined;
    const r2 = await rig({ positionProvider: () => { session?.update({ episode: 'ep-1', show: 'show-1', positionMs: 9, playing: false }); return { episode: 'ep-1', show: 'show-1', positionMs: 9, playing: false }; } }, { core: c2 });
    session = r2.session;
    r2.host.report({ type: 'session', event: { event: 'askReceived' }, json: '{}' });
    await settle();
    expect(c2.names.slice(-2)).toEqual(['position_read', 'update']);
  });

  test('an app call made from an event listener runs after the step being carried out (one serial queue)', async () => {
    const core = new FakeCore();
    core.respond = i => i.name === 'cell_event' ? { effects: [fx.pause({ kind: 'ended' }), fx.cell(1, { command: 'presence', payload: 'eA==' }), fx.state()] } : undefined;
    const r = await rig({}, { core });
    r.session.on(e => { if (e.type === 'pause') r.session.update({ ...playing, playing: false }); });
    r.host.report({ type: 'session', event: { event: 'yielded' }, json: '{"event":"yielded"}' });
    await settle();
    const names = core.names.filter(n => n !== 'command_result');
    expect(names.slice(-2)).toEqual(['cell_event', 'update']);
    expect(r.host.commands.length).toBe(1);
  });

  test('ReadPosition reads the provider and answers with its reading, nothing loaded, or a failure', async () => {
    for (const [provider, answer] of [
      [() => ({ episode: 'ep-1', show: 'show-1', positionMs: 65_001, ratePermille: 1_250, playing: false }), 'position_read'],
      [async () => ({ episode: 'ep-1', show: 'show-1', positionMs: 1, playing: false }), 'position_read'],
      [() => undefined, 'position_nothing_loaded'],
      [() => { throw new Error('gone'); }, 'position_failed'],
      [() => ({ episode: 'ep-1', show: 'show-1', positionMs: -1, playing: false }), 'position_failed'],
      [undefined, 'position_failed'],
    ] as const) {
      const core = new FakeCore();
      core.respond = i => i.name === 'cell_event' ? { effects: [fx.pause({ kind: 'ended' }), fx.read(4, 99)] } : undefined;
      const r = await rig(provider ? { positionProvider: provider } : {}, { core });
      r.host.report({ type: 'session', event: { event: 'askReceived' }, json: '{}' });
      await settle();
      const got = core.inputs.find(i => i.name.startsWith('position_'));
      expect({ answer, got: got?.name, read: got?.args[0] }).toEqual({ answer, got: answer, read: 4 });
      if (answer === 'position_read' && provider) expect((got?.args[1] as { positionMs: number }).positionMs).toBe((await provider())!.positionMs);
    }
  });

  test('a request gets its own outcome; an aborted caller is cancelled through the machine; an aborted signal never asks', async () => {
    const core = new FakeCore();
    core.respond = i => i.name === 'request_playback' && core.named('request_playback').length === 3
      ? { effects: [fx.cell(1, { command: 'take', state: null }), fx.resolved(3, { kind: 'play' })], request: 3n } : undefined;
    const r = await rig({}, { core });
    const controller = new AbortController();
    const first = r.session.requestPlayback({ signal: controller.signal });
    const second = r.session.requestPlayback();
    controller.abort();
    await settle();
    expect(core.named('cancel_request')).toEqual([{ name: 'cancel_request', args: [1] }]);
    // The machine answers each by its ID, whenever it does.
    const outcomes: NowPlayingRequestOutcome[] = [];
    void second.then(o => outcomes.push(o));
    core.respond = i => i.name === 'cell_event' ? { effects: [fx.resolved(2, { kind: 'declined', by: { id: OTHER, isThisDevice: false } }), fx.resolved(1, { kind: 'cancelled' })] } : undefined;
    r.host.report({ type: 'session', event: { event: 'declined' }, json: '{}' });
    expect(await first).toEqual({ kind: 'cancelled' });
    await settle();
    expect(outcomes).toEqual([{ kind: 'declined', by: { id: OTHER, isThisDevice: false } }]);
    // Resolved in the same step as the request: the caller is answered.
    core.respond = i => i.name === 'request_playback' ? { effects: [fx.resolved(3, { kind: 'play' })], request: 3n } : undefined;
    expect(await r.session.requestPlayback()).toEqual({ kind: 'play' });
    const before = core.named('request_playback').length;
    expect(await r.session.requestPlayback({ signal: AbortSignal.abort() })).toEqual({ kind: 'cancelled' });
    expect(core.named('request_playback').length).toBe(before);
    r.session.cancelRequest();
    expect(core.named('cancel_request').at(-1)).toEqual({ name: 'cancel_request', args: [undefined] });
  });

  test('the timer is armed from next_deadline; a throttled timer is made up for by the next frame; checkNow and resumed reach the machine', async () => {
    const core = new FakeCore();
    core.respond = i => i.name === 'opened' || i.name === 'tick' ? { effects: [], nextDeadline: 20_000n + BigInt(core.named('tick').length) * 10_000n } : undefined;
    const r = await rig({}, { core });
    await r.clock.advance(9_999);
    expect(core.named('tick').length).toBe(0);
    await r.clock.advance(1);
    expect(core.named('tick').length).toBe(1);
    r.clock.throttled = true;
    await r.clock.advance(15_000);
    expect(core.named('tick').length).toBe(1);
    r.host.report({ type: 'sent', kind: 'beat', frame: '' });
    await settle();
    expect(core.named('tick').length).toBe(2);
    r.session.checkNow(); r.session.resumed();
    expect(core.names.slice(-2)).toEqual(['tick', 'resumed']);
  });

  test('update reaches the machine, and a value it refuses throws NowPlayingCodingError', async () => {
    const core = new FakeCore();
    const r = await rig({}, { core });
    r.session.update(playing);
    expect(core.named('update')[0]?.args[0]).toEqual({ ...playing, ratePermille: 1_000 });
    core.updateError = Object.assign(new Error('badText'), { name: 'AccountFault', kind: 'Malformed', code: 'nowPlaying:badText' });
    let refused: unknown;
    try { r.session.update({ ...playing, episode: ' ' }); } catch (error) { refused = error; }
    expect(refused instanceof NowPlayingCodingError && refused.code).toBe('badText');
    expect(() => r.session.update({ ...playing, positionMs: -1 })).toThrow(NowPlayingCodingError);
  });

  test('StateChanged renders state_json; the stream, the policy and the provider are delivered', async () => {
    const core = new FakeCore();
    const r = await rig({}, { core });
    const seen: unknown[] = [];
    r.session.subscribe(s => seen.push(s.availability));
    core.state = { ...core.state, availability: { kind: 'available' }, isHolder: true };
    core.respond = i => i.name === 'stream' ? { effects: [fx.state()] } : undefined;
    r.session.streamChanged(false);
    expect([seen, r.session.state.isHolder, core.named('stream')[0]?.args]).toEqual([[{ kind: 'available' }], true, [false]]);
    r.session.handoffPolicy = 'never';
    r.session.positionProvider = () => undefined;
    expect(core.names.slice(-2)).toEqual(['set_handoff_policy', 'set_position_provider']);
  });

  test('CloseCell closes the host and the timer, ends leave(), and nothing more reaches the machine', async () => {
    const core = new FakeCore();
    core.respond = i => i.name === 'opened' ? { effects: [], nextDeadline: 50_000n }
      : i.name === 'leave' ? { effects: [fx.pause({ kind: 'ended' }), fx.cell(9, { command: 'leave' })] }
        : i.name === 'command_result' ? { effects: [fx.close()] } : undefined;
    const r = await rig({}, { core });
    expect(r.clock.pending).toBe(1);
    await r.session.leave();
    expect([r.host.closed, r.clock.pending, r.events[0]?.type]).toEqual([1, 0, 'pause']);
    const count = core.inputs.length;
    r.session.update(playing); r.session.close(); r.session.checkNow();
    await r.clock.advance(60_000);
    expect(core.inputs.length).toBe(count);
  });

  test('events before the first listener are kept for it', async () => {
    const core = new FakeCore();
    core.respond = i => i.name === 'opened' ? { effects: [fx.pause({ kind: 'displaced' }), fx.availability({ kind: 'available' })] } : undefined;
    const r = await rig({}, { core, listen: false });
    const kept: string[] = [];
    r.session.on(e => kept.push(e.type));
    expect(kept).toEqual(['pause', 'availabilityChanged']);
  });

  test('retry opens a new host only when the machine allows it, and reports its join', async () => {
    const core = new FakeCore();
    const r = await rig({}, { core });
    await r.session.retry();
    expect(r.hosts.length).toBe(1);
    core.retry = true;
    await r.session.retry();
    await settle();
    expect([r.hosts.length, r.hosts[0]?.closed, core.named('opened').length]).toEqual([2, 1, 2]);
    // The old host's reports no longer reach the machine.
    const count = core.inputs.length;
    r.hosts[0]!.report({ type: 'session', event: { event: 'x' }, json: '{}' });
    await settle();
    expect(core.inputs.length).toBe(count);
  });

  test('the page life cycle hooks reconnect, run what is due, resume, and close on unload', async () => {
    const core = new FakeCore();
    const r = await rig({}, { core });
    const win = new EventTarget(); const doc = Object.assign(new EventTarget(), { visibilityState: 'hidden' });
    let retries = 0;
    const detach = attachNowPlayingLifecycle(r.session, { retryNow: () => { retries++; } }, { window: win, document: doc });
    doc.dispatchEvent(new Event('visibilitychange'));
    expect(retries).toBe(0);
    doc.visibilityState = 'visible'; doc.dispatchEvent(new Event('visibilitychange'));
    win.dispatchEvent(new Event('online'));
    doc.dispatchEvent(new Event('resume'));
    expect([retries, core.names.slice(-3)]).toEqual([3, ['tick', 'tick', 'resumed']]);
    win.dispatchEvent(Object.assign(new Event('pagehide'), { persisted: true }));
    expect(core.named('close').length).toBe(0);
    win.dispatchEvent(Object.assign(new Event('pagehide'), { persisted: false }));
    expect(core.named('close').length).toBe(1);
    detach();
  });
});

void (null as unknown as Input);
