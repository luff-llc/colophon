// The cell host's reference loop against real endpoints of two members of a local account, over an in-memory carrier,
// with a manual clock and stores whose writes the test completes: effects in order, the acknowledgement only after the
// durable write, inputs kept and commands held while a write is in progress, a failed write retried, a stale view
// replaced, a backwards clock recovered from the stored claim, and frames handed on as their own text.
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { accountOf, CellHostError, sessionFrameText, SessionCellHost, type CellCarrier, type CellHostEvent, type CellHostOptions, type StreamCell } from '../src/hosts/index.js';
import { init } from '../src/session/index.js';
import { approveByScan, Device } from '../test05/support.ts';
import { SIGN_TIMEOUT_MS, TICK_RETRY_MS } from '../src/hosts/cell-host.js';
import { ManualClock, RefusingEngine, settle, TestStore } from './fakes.ts';

const NS = 'listening.podcasts';
const CELL = 'now-playing';

/** Every frame one cell sends reaches every other attached cell, in order, a moment later. */
class LoopCarrier implements CellCarrier {
  readonly cells = new Set<StreamCell>();
  readonly carried: { from: StreamCell; frame: string }[] = [];
  paused = false;
  private backlog: (() => void)[] = [];
  private sender: StreamCell | undefined;
  /** A carrier view for one cell, so the carrier knows who sent each frame. */
  for(): CellCarrier {
    let mine: StreamCell | undefined;
    return {
      attach: cell => { mine = cell; this.cells.add(cell); queueMicrotask(() => cell.linkUp()); },
      detach: cell => { this.cells.delete(cell); },
      sendSession: frame => { this.sender = mine; this.send(frame); return true; },
    };
  }
  attach(cell: StreamCell): void { this.cells.add(cell); }
  detach(cell: StreamCell): void { this.cells.delete(cell); }
  sendSession(frame: string): boolean { this.send(frame); return true; }
  private send(frame: string): void {
    const from = this.sender as StreamCell;
    this.carried.push({ from, frame });
    const deliver = (): void => { for (const c of [...this.cells]) if (c !== from) c.deliver(frame); };
    if (this.paused) this.backlog.push(deliver); else queueMicrotask(deliver);
  }
  resume(): void { this.paused = false; for (const d of this.backlog.splice(0)) d(); }
}

let first: Device; let second: Device;
beforeAll(async () => {
  await init();
  first = await Device.make({ namespaces: [NS] });
  await first.session.create();
  second = await Device.make({ medium: first.medium, namespaces: [NS] });
  await second.session.restore();
  await approveByScan(second.session, first.session);
  await second.session.refresh();
  if (second.session.phase.kind !== 'ready') throw new Error(second.describe());
});
afterAll(() => { first.close(); second.close(); });

async function pair(clock = new ManualClock(), extra: Partial<CellHostOptions> = {}) {
  const carrier = new LoopCarrier();
  const stores = { a: new TestStore(undefined, (run, ms) => { clock.setTimer(run, ms); }), b: new TestStore(undefined, (run, ms) => { clock.setTimer(run, ms); }) };
  const logs = { a: [] as CellHostEvent[], b: [] as CellHostEvent[] };
  const open = (device: Device, which: 'a' | 'b'): Promise<SessionCellHost> => SessionCellHost.open({ account: accountOf(device.session), carrier: carrier.for(), namespace: NS, cell: CELL,
    store: stores[which], clock, ...(which === 'a' ? extra : {}) }, e => { if (e.type !== 'joined') logs[which].push(e); });
  const a = await open(first, 'a'); const b = await open(second, 'b');
  await settle();
  // No test ever has two saves of one cell in flight.
  return { clock, carrier, stores, logs, a, b, open, close: () => { a.close(); b.close(); expect([stores.a.maxInflight, stores.b.maxInflight].every(n => n <= 1)).toBe(true); } };
}
const shape = (e: CellHostEvent): string => e.type === 'session' ? `event:${e.event.event}` : e.type === 'sent' ? `sent:${e.kind}` : e.type === 'persist' ? `persist:${e.phase}` : e.type;

describe('the cell host', () => {
  /** A holds the cell alone (B has gone), on an account the test can make refuse. */
  async function aloneHolding() {
    const engine = new RefusingEngine(accountOf(first.session));
    const r = await pair(new ManualClock(), { account: engine });
    await r.a.command('take', { command: 'take', state: btoa('anchor-0') });
    await settle();
    expect(r.a.current!.is_holder()).toBe(true);
    r.b.close(); await settle();
    return { r, engine };
  }
  const beats = (log: CellHostEvent[]): number => log.filter(e => e.type === 'sent' && e.kind === 'beat').length;

  test('a host whose engine refuses every input while the session has it open fails closed within the bound', async () => {
    const { r, engine } = await aloneHolding();
    engine.refusing = true;
    // The default beat is 5 s: the first refused tick comes within one beat, then one retry a second until the third.
    const bound = 5_000 + 2 * TICK_RETRY_MS + 100;
    for (let t = 0; t < bound && r.a.state !== 'failed'; t += 100) { await r.clock.advance(100); await settle(1); }
    expect(r.logs.a.some(e => e.type === 'failed' && e.reason === 'engine')).toBe(true);
    expect(r.a.current).toBeUndefined();
    expect(r.carrier.cells.has(r.a)).toBe(false);
    await expect(r.a.command('ask', { command: 'ask' })).rejects.toBeInstanceOf(CellHostError);
    r.close();
  });

  const refusedTicks = (log: CellHostEvent[], c: string): number => log.filter(e => e.type === 'error' && e.code === c && e.during === 'tick').length;
  const failedReason = (log: CellHostEvent[]): string | undefined => { const f = log.find(e => e.type === 'failed'); return f?.type === 'failed' ? f.reason : undefined; };

  test('refusals before a lock do not add to one after it', async () => {
    const { r, engine } = await aloneHolding();
    engine.refusing = true;
    for (let i = 0; i < 200 && refusedTicks(r.logs.a, 'locked') < 2; i++) { await r.clock.advance(100); await settle(1); }
    // Locked by the app: the count starts again.
    engine.sessionLocked = true;
    const before = r.logs.a.filter(e => e.type === 'error').length;
    for (let i = 0; i < 200 && r.logs.a.filter(e => e.type === 'error').length === before; i++) { await r.clock.advance(100); await settle(1); }
    engine.sessionLocked = false;
    // One transient refusal after the unlock, then the engine answers: a healthy cell does not fail.
    const mark = refusedTicks(r.logs.a, 'locked');
    for (let i = 0; i < 200 && refusedTicks(r.logs.a, 'locked') === mark; i++) { await r.clock.advance(100); await settle(1); }
    engine.refusing = false;
    await r.clock.advance(3 * TICK_RETRY_MS); await settle();
    expect([failedReason(r.logs.a), r.a.state]).toEqual([undefined, 'open']);
    r.close();
  });

  test('an acknowledgement the engine refused during a lock is delivered after the unlock', async () => {
    const engine = new RefusingEngine(accountOf(first.session));
    const r = await pair(new ManualClock(), { account: engine });
    r.stores.a.hold = true;
    const taking = r.a.command('take', { command: 'take', state: btoa('anchor-a') });
    await settle();
    expect(r.a.current!.awaiting_persist()).toBeDefined();
    engine.refusing = true; engine.sessionLocked = true;
    r.stores.a.release(); await settle();
    await taking;
    await r.b.command('take', { command: 'take', state: btoa('anchor-b') });
    await settle();
    expect(r.b.current!.is_holder()).toBe(true);
    for (let i = 0; i < 5; i++) await r.clock.advance(1_000);
    expect(r.a.current!.awaiting_persist()).toBeDefined();
    engine.refusing = false; engine.sessionLocked = false;
    await r.clock.advance(TICK_RETRY_MS + 100); await settle();
    expect(r.a.current!.awaiting_persist()).toBeUndefined();
    for (let i = 0; i < 10; i++) await r.clock.advance(1_000);
    // Both took the free cell at term 1 (A's take was decided before B's, but could not be sent): the claims order by
    // holder (§S4), so the greater member ID holds and the other yields to it.
    const winner = r.a.me > r.b.me ? r.a.me : r.b.me;
    expect([r.a.current!.holder(), r.b.current!.holder()]).toEqual([winner, winner]);
    expect([r.a.current!.is_holder(), r.b.current!.is_holder()]).toEqual([winner === r.a.me, winner === r.b.me]);
    expect(failedReason(r.logs.a)).toBeUndefined();
    r.close();
  });

  test('a delegation that cannot be renewed before it ends fails the cell', async () => {
    const engine = new RefusingEngine(accountOf(first.session));
    // A delegation of 3 min from a minute ago: it ends in 2 min, and its renewal starts after 1 min.
    const r = await pair(new ManualClock(), { account: engine, delegationMs: 180_000 });
    await r.a.command('take', { command: 'take', state: btoa('anchor-a') });
    await settle();
    engine.signFailing = true;
    for (let i = 0; i < 120 && failedReason(r.logs.a) === undefined; i++) await r.clock.advance(1_000);
    expect([failedReason(r.logs.a), r.a.state]).toEqual(['delegation', 'failed']);
    r.close();
  });

  test('a renewal that fails once is tried again, and the other members keep accepting the host', async () => {
    const engine = new RefusingEngine(accountOf(first.session));
    const r = await pair(new ManualClock(), { account: engine, delegationMs: 300_000 });
    await r.a.command('take', { command: 'take', state: btoa('anchor-a') });
    await settle();
    engine.signFailing = true;
    const renewalFailed = (): boolean => r.logs.a.some(e => e.type === 'error' && e.during === 'delegation');
    for (let i = 0; i < 120 && !renewalFailed(); i++) await r.clock.advance(1_000);
    expect(renewalFailed()).toBe(true);
    engine.signFailing = false;
    // Past the first delegation's end and the receivers' clock slack (60 s): A still seals its frames and B still hears
    // it hold (without the renewal A's frames could not be sealed, and B would see A lapse).
    const unsent = (): number => r.logs.a.filter(e => e.type === 'unsent').length;
    const lapsed = (): number => r.logs.b.filter(e => e.type === 'session' && e.event.event === 'holderLapsed').length;
    const [unsentBefore, lapsedBefore] = [unsent(), lapsed()];
    // The member key signs on the event loop (WebCrypto): let real time pass with each step so a renewal completes.
    for (let i = 0; i < 400; i++) { await r.clock.advance(1_000); await new Promise(resolve => setTimeout(resolve, 1)); }
    expect(failedReason(r.logs.a)).toBeUndefined();
    expect([unsent(), lapsed()]).toEqual([unsentBefore, lapsedBefore]);
    expect(r.b.current!.holder()).toBe(r.a.me);
    r.close();
  });

  test('while an acknowledgement is pending no other input reaches the endpoint, and each attempt is one refusal', async () => {
    const engine = new RefusingEngine(accountOf(first.session));
    const r = await pair(new ManualClock(), { account: engine });
    r.stores.a.hold = true;
    const taking = r.a.command('take', { command: 'take', state: btoa('anchor-a') }).catch(() => {});
    await settle();
    // The engine refuses while the session has it open; the write completes: the acknowledgement is pending.
    engine.refusing = true;
    const mark = r.logs.a.length;
    r.stores.a.release(); await settle();
    await taking;
    // B keeps sending (frames for A) and A's clock runs: nothing but the acknowledgement may reach A's endpoint.
    for (let i = 0; i < 40 && failedReason(r.logs.a) === undefined; i++) {
      await r.b.command('presence', { command: 'presence', payload: btoa('{}') }).catch(() => {});
      await r.clock.advance(100); await settle(1);
    }
    const errors = r.logs.a.slice(mark).flatMap(e => e.type === 'error' ? [e.during] : []);
    expect(failedReason(r.logs.a)).toBe('engine');
    expect(errors).toEqual(['persisted', 'persisted', 'persisted']);
    r.close();
  });

  test('a renewal whose signature never returns fails the cell before the delegation ends', async () => {
    const engine = new RefusingEngine(accountOf(first.session));
    // Ends in 4 min; the renewal starts after 1 min, and its signature never comes back.
    const r = await pair(new ManualClock(), { account: engine, delegationMs: 300_000 });
    await r.a.command('take', { command: 'take', state: btoa('anchor-a') });
    await settle();
    engine.signHangs = true;
    let seconds = 0;
    for (; seconds < 300 && failedReason(r.logs.a) === undefined; seconds++) await r.clock.advance(1_000);
    expect(failedReason(r.logs.a)).toBe('delegation');
    expect(seconds).toBeLessThan(240);
    expect(seconds).toBeGreaterThanOrEqual(230);
    r.close();
  });

  /** Opens while the manual clock moves by `ms`, a second at a time; the error's name, or undefined if it opened. */
  async function openFails(options: CellHostOptions, clock: ManualClock, ms: number): Promise<string | undefined> {
    let outcome: { error?: string } | undefined;
    void SessionCellHost.open(options).then(h => { h.close(); outcome = {}; }, (e: unknown) => { outcome = { error: e instanceof Error ? (e instanceof CellHostError ? e.code : e.name) : String(e) }; });
    for (let t = 0; t <= ms && !outcome; t += 1_000) { await clock.advance(1_000); await new Promise(resolve => setTimeout(resolve, 1)); }
    for (let i = 0; i < 100 && !outcome; i++) await settle();
    return outcome ? outcome.error : 'still opening';
  }

  test('an open whose delegation is never signed fails within the bound', async () => {
    const engine = new RefusingEngine(accountOf(first.session));
    engine.signHangs = true;
    const clock = new ManualClock();
    const options: CellHostOptions = { account: engine, carrier: new LoopCarrier().for(), namespace: NS, cell: CELL, store: new TestStore(undefined, (run, ms) => { clock.setTimer(run, ms); }), clock };
    expect(await openFails(options, clock, SIGN_TIMEOUT_MS + 2_000)).toBe('DelegationTimeout');
  });

  test('an open whose store never loads fails within the bound', async () => {
    const clock = new ManualClock();
    const store = new TestStore(undefined, (run, ms) => { clock.setTimer(run, ms); });
    store.loadHang = true;
    const options: CellHostOptions = { account: accountOf(first.session), carrier: new LoopCarrier().for(), namespace: NS, cell: CELL, store, clock };
    expect(await openFails(options, clock, 12_000)).toBe('timeout');
  });

  test('a leave during a lock with a pending acknowledgement returns at its deadline', async () => {
    const engine = new RefusingEngine(accountOf(first.session));
    const r = await pair(new ManualClock(), { account: engine });
    r.stores.a.hold = true;
    const taking = r.a.command('take', { command: 'take', state: btoa('anchor-a') }).catch(() => {});
    await settle();
    engine.refusing = true; engine.sessionLocked = true;
    r.stores.a.release(); await settle();
    await taking;
    // The acknowledgement is pending (the session is locked): the leave waits behind it, but not past its deadline.
    let left: string | undefined;
    void r.a.leave().then(x => { left = x; }, () => { left = 'threw'; });
    await settle();
    await r.clock.advance(9_999); await settle();
    expect([left, r.a.state]).toEqual([undefined, 'open']);
    await r.clock.advance(1); await settle();
    expect([left, r.a.state]).toEqual(['closedBeforeWritten', 'closed']);
    engine.refusing = false; engine.sessionLocked = false;
    r.close();
  });

  test('an open whose fence reservation never settles fails within the bound', async () => {
    const clock = new ManualClock();
    const store = new TestStore(undefined, (run, ms) => { clock.setTimer(run, ms); });
    store.hang = 1;
    const options: CellHostOptions = { account: accountOf(first.session), carrier: new LoopCarrier().for(), namespace: NS, cell: CELL, store, clock };
    expect(await openFails(options, clock, 12_000)).toBe('timeout');
    for (const h of store.hung.splice(0)) h();
  });

  test('a rebuild whose delegation is never signed fails the cell', async () => {
    const engine = new RefusingEngine(accountOf(first.session));
    const r = await pair(new ManualClock(), { account: engine });
    await r.a.command('take', { command: 'take', state: btoa('anchor-a') });
    await settle();
    engine.signHangs = true;
    // A clock that went back rebuilds the endpoint, whose delegation is never signed.
    r.clock.jump(r.clock.mono - 1_000);
    void r.a.command('presence', { command: 'presence', payload: btoa('{}') }).catch(() => {});
    await settle();
    expect(r.a.state).toBe('rebuilding');
    for (let i = 0; i < 40 && failedReason(r.logs.a) === undefined; i++) { await r.clock.advance(1_000); await new Promise(resolve => setTimeout(resolve, 1)); }
    expect([failedReason(r.logs.a), r.a.state]).toEqual(['delegation', 'failed']);
    r.close();
  });

  test('a store whose reads never answer after a failed write fails the cell', async () => {
    const r = await pair(new ManualClock(), { persistAttempts: 3 });
    // Every save fails, and the read of what is held after each failure never answers.
    r.stores.a.failures = 1_000; r.stores.a.loadHang = true;
    void r.a.command('take', { command: 'take', state: btoa('anchor-a') }).catch(() => {});
    for (let i = 0; i < 60 && failedReason(r.logs.a) === undefined; i++) await r.clock.advance(1_000);
    expect(failedReason(r.logs.a)).toBe('store');
    r.stores.a.loadHang = false;
    r.close();
  });

  test('frames kept behind a pending acknowledgement are bounded like the endpoint\'s queue', async () => {
    const engine = new RefusingEngine(accountOf(first.session));
    // One command at most: the frames kept behind the acknowledgement do not depend on it.
    const r = await pair(new ManualClock(), { account: engine, maxCommands: 1 });
    r.stores.a.hold = true;
    const taking = r.a.command('take', { command: 'take', state: btoa('anchor-a') }).catch(() => {});
    await settle();
    engine.refusing = true; engine.sessionLocked = true;
    r.stores.a.release(); await settle();
    await taking;
    const drops = (): number => r.logs.a.filter(e => e.type === 'drop' && e.reason === 'queueFull').length;
    for (let i = 0; i < 3; i++) r.a.deliver('{}');
    await settle();
    expect(drops()).toBe(0);
    const big = 'x'.repeat(600_000);
    r.a.deliver(big); r.a.deliver(big);
    await settle();
    expect(drops()).toBe(1);
    engine.refusing = false; engine.sessionLocked = false;
    r.close();
  });

  test('a host whose session is locked is suspended, and its tick runs again after the unlock', async () => {
    const { r, engine } = await aloneHolding();
    engine.refusing = true; engine.sessionLocked = true;
    for (let i = 0; i < 30; i++) { await r.clock.advance(1_000); await settle(1); }
    expect([r.a.state, r.logs.a.some(e => e.type === 'failed')]).toEqual(['open', false]);
    const before = beats(r.logs.a);
    // Unlocked, with no frame, command or write to drive it: the retried tick runs the endpoint, and A beats.
    engine.refusing = false; engine.sessionLocked = false;
    await r.clock.advance(TICK_RETRY_MS + 100); await settle();
    expect(beats(r.logs.a)).toBeGreaterThan(before);
    expect(r.logs.a.some(e => e.type === 'failed')).toBe(false);
    r.close();
  });

  test('a Persist holds back what follows it until its durable write completes; then it is acknowledged, in order', async () => {
    const r = await pair();
    r.stores.a.hold = true;
    const mark = r.logs.a.length;
    await r.a.command('take', { command: 'take', state: btoa('anchor-0') });
    await settle();
    expect(r.logs.a.slice(mark).map(shape)).toEqual(['persist:started']);
    expect(r.stores.a.heldWrites).toBe(1);
    expect(r.a.current!.awaiting_persist()).toBeDefined();
    r.stores.a.release();
    await settle();
    expect(r.logs.a.slice(mark).map(shape).filter(s => s !== 'event:holderChanged').slice(0, 5)).toEqual(['persist:started', 'persist:stored', 'sent:take', 'sent:state', 'event:becameHolder']);
    expect(r.a.current!.awaiting_persist()).toBeUndefined();
    expect(r.a.storedClaim).toBe(r.stores.a.value);
    expect(r.logs.b.some(e => e.type === 'session' && e.event.event === 'holderChanged')).toBe(true);
    r.close();
  });

  test('while a write is in progress, frames and a tick are kept and a command is held; all run after it, in order', async () => {
    const r = await pair();
    r.stores.a.hold = true;
    await r.a.command('take', { command: 'take', state: null });
    // A frame from B arrives meanwhile, a tick falls due, and the app publishes.
    await r.b.command('presence', { command: 'presence', payload: btoa('{"label":"Kitchen"}') });
    await settle();
    const publishing = r.a.command('publish', { command: 'publish', id: 'AAAAAAAAAAAAAAAAAAAAAA', payload: btoa('anchor-1') });
    await settle();
    await r.clock.advance(6_000);
    const kept = r.logs.a.filter(e => e.type === 'queued').map(e => (e as { input: string }).input);
    expect(kept).toContain('frame');
    expect(kept.filter(k => k === 'tick').length).toBeLessThanOrEqual(1);
    expect(r.logs.a.some(e => e.type === 'commandHeld' && e.command === 'publish')).toBe(true);
    expect(r.logs.a.some(e => e.type === 'sent' && e.kind === 'msg')).toBe(false);
    const mark = r.logs.a.length;
    r.stores.a.release();
    await publishing;
    await settle();
    const after = r.logs.a.slice(mark).map(shape);
    expect(after.indexOf('persist:stored')).toBe(0);
    expect(after.indexOf('event:becameHolder')).toBeLessThan(after.indexOf('event:presenceChanged'));
    expect(after.indexOf('event:presenceChanged')).toBeLessThan(after.indexOf('sent:msg'));
    expect(r.logs.a.filter(e => e.type === 'drop')).toEqual([]);
    r.close();
  });

  test('a failed write is retried and never acknowledged until it succeeds', async () => {
    const r = await pair();
    r.stores.a.failures = 2;
    await r.a.command('take', { command: 'take', state: null });
    await settle();
    expect(r.logs.a.filter(e => e.type === 'persist' && e.phase === 'failed').length).toBe(1);
    expect(r.logs.a.some(e => e.type === 'sent' && e.kind === 'take')).toBe(false);
    await r.clock.advance(250);
    expect(r.logs.a.filter(e => e.type === 'persist' && e.phase === 'failed').length).toBe(2);
    expect(r.a.current!.awaiting_persist()).toBeDefined();
    await r.clock.advance(250);
    expect(r.logs.a.filter(e => e.type === 'persist' && e.phase === 'stored').length).toBe(1);
    expect(r.logs.a.some(e => e.type === 'sent' && e.kind === 'take')).toBe(true);
    expect(r.stores.a.writes.length).toBe(3);
    r.close();
  });

  test('a stale view is replaced (set_account) and the input runs', async () => {
    const r = await pair();
    // A third member is approved on A's device: A's engine has a new authority head.
    const third = await Device.make({ medium: first.medium, namespaces: [NS] });
    await third.session.restore();
    await approveByScan(third.session, first.session);
    const mark = r.logs.a.length;
    await r.b.command('presence', { command: 'presence', payload: btoa('{"label":"Car"}') });
    await settle();
    const after = r.logs.a.slice(mark).map(shape);
    expect(after.indexOf('stale')).toBeGreaterThanOrEqual(0);
    expect(after.indexOf('account')).toBeGreaterThan(after.indexOf('stale'));
    expect(after).toContain('event:presenceChanged');
    expect(r.a.stats.stale).toBe(1);
    third.close();
    r.close();
  });

  test('a clock that goes back rebuilds the endpoint from the stored claim; a restarted holder is gated', async () => {
    const r = await pair();
    await r.a.command('take', { command: 'take', state: btoa('anchor-0') });
    await settle();
    expect(r.a.current!.is_holder()).toBe(true);
    const key = r.a.current!.key_id();
    r.clock.jump(r.clock.mono - 5_000);
    await r.b.command('presence', { command: 'presence', payload: btoa('{}') });
    await new Promise(resolve => setTimeout(resolve, 100));
    await settle();
    expect(r.logs.a.some(e => e.type === 'rebuilt' && e.reason === 'clockBackwards')).toBe(true);
    expect(r.a.current!.key_id()).not.toBe(key);
    expect(r.a.current!.joined()).toBe(true);
    expect(JSON.parse(r.a.current!.view_json()).gated).toBe(true);
    // It waits out askTimeoutMs, then retakes.
    await r.clock.advance(2_000);
    expect(JSON.parse(r.a.current!.view_json()).gated).toBe(false);
    expect(r.a.current!.is_holder()).toBe(true);
    r.close();
  });

  test('frames reach the endpoint as the text the carrier delivered; a re-serialised frame would differ and is refused', async () => {
    const r = await pair();
    await r.a.command('take', { command: 'take', state: btoa('anchor-0') });
    await settle();
    const sent = r.carrier.carried.filter(c => c.from === r.a).map(c => c.frame);
    expect(sent.length).toBeGreaterThan(0);
    const frame = sent[sent.length - 1]!;
    // Out of a home message, wherever `frame` sits among the other members.
    expect(sessionFrameText(`{"type":"session","frame":${frame},"retained":true}`)).toBe(frame);
    expect(sessionFrameText(`{"n":7, "type":"session", "frame" : ${frame} }`)).toBe(frame);
    expect(sessionFrameText(`{"type":"session","frame":${frame},"frame":${frame}}`)).toBeUndefined();
    expect(sessionFrameText(`{"type":"session"}`)).toBeUndefined();
    // A frame whose text is not canonical (an escape a JSON parser decodes): re-serialising would hand the codec other
    // bytes than were carried, and would make it canonical. The host hands on the carried text; the codec refuses it.
    const escaped = frame.replace('"cell":"now-playing"', '"cell":"now\\u002dplaying"');
    expect(escaped).not.toBe(frame);
    const message = `{"type":"session","frame":${escaped}}`;
    expect(sessionFrameText(message)).toBe(escaped);
    expect(JSON.stringify((JSON.parse(message) as { frame: unknown }).frame)).toBe(frame);
    const drops = r.b.stats.drops;
    r.b.deliver(sessionFrameText(message)!);
    expect(r.b.stats.drops).toBe(drops + 1);
    r.close();
  });

  test('listeners that call back into the host from every event never re-enter the endpoint', async () => {
    const r = await pair();
    let lastFrame: string | undefined;
    let calls = 0;
    r.a.on(e => {
      // Everything a listener can do, synchronously, from every event: each becomes a later job.
      calls++;
      if (e.type === 'sent') lastFrame = e.frame;
      r.a.accountChanged();
      r.a.linkUp();
      if (lastFrame && calls < 200) r.b.deliver(lastFrame);
      if (calls < 20) void r.a.command('presence', { command: 'presence', payload: btoa('{}') }).catch(() => {});
      if (e.type === 'persist' && e.phase === 'started') {
        // A backwards clock and an input while the write is under way: the rebuild waits for that write.
        r.clock.jump(r.clock.mono - 1_000);
        r.a.deliver(lastFrame ?? '{}');
      }
    });
    r.stores.a.hold = true;
    await r.a.command('take', { command: 'take', state: btoa('anchor-0') });
    await settle();
    expect(r.a.writePending).toBe(true);
    expect(r.logs.a.some(e => e.type === 'rebuilt')).toBe(true);
    // Rebuilt only once the write completes, and from the claim it stored.
    expect(r.a.current).toBeUndefined();
    r.stores.a.release();
    await new Promise(resolve => setTimeout(resolve, 100));
    await settle();
    expect(r.a.state).toBe('open');
    expect(JSON.parse(r.a.storedClaim!).claim.holder).toBe(first.session.memberId);
    expect(JSON.parse(r.a.current!.claim_json()!).holder).toBe(first.session.memberId);
    expect(r.logs.a.filter(e => e.type === 'error')).toEqual([]);
    r.close();
  });

  test('a delegation that cannot be signed: open fails, and nothing stays attached or allocated', async () => {
    const carrier = new LoopCarrier();
    const account = { ...accountOf(first.session), signRaw: async () => { throw new Error('the key is unavailable'); } };
    let failed: unknown;
    try { await SessionCellHost.open({ account, carrier, namespace: NS, cell: CELL, store: new TestStore(), clock: new ManualClock() }); } catch (error) { failed = error; }
    expect(failed).toBeInstanceOf(Error);
    expect(carrier.cells.size).toBe(0);
  });

  test('a rebuild that fails leaves the cell failed: held and new commands are refused, not left waiting', async () => {
    const clock = new ManualClock();
    let signing = true;
    const r = await pair(clock);
    const real = accountOf(first.session);
    // The next delegation (the rebuild's) cannot be signed.
    (r.a as unknown as { account: typeof real }).account = { ...real, signRaw: async body => { if (signing) throw new Error('the key is unavailable'); return real.signRaw(body); } };
    r.clock.jump(r.clock.mono - 1_000);
    const held = r.a.command('presence', { command: 'presence', payload: btoa('{}') }).then(() => undefined, (error: CellHostError) => error.code);
    await new Promise(resolve => setTimeout(resolve, 50));
    await settle();
    expect(r.logs.a.some(e => e.type === 'failed' && e.reason === 'rebuild')).toBe(true);
    expect(r.a.state).toBe('failed');
    expect(await held).toBe('failed');
    let code: string | undefined;
    try { await r.a.command('ask', { command: 'ask' }); } catch (error) { code = (error as CellHostError).code; }
    expect(code).toBe('failed');
    expect(r.carrier.cells.has(r.a)).toBe(false);
    signing = false;
    r.close();
  });

  test('a store that keeps failing fails the cell: it stops acting and says so', async () => {
    const r = await pair(new ManualClock(), { persistAttempts: 3 });
    r.stores.a.failures = 1_000;
    await r.a.command('take', { command: 'take', state: null });
    const waiting = r.a.command('publish', { command: 'publish', id: 'AAAAAAAAAAAAAAAAAAAAAA', payload: btoa('x') }).then(() => undefined, (error: CellHostError) => error.code);
    await settle();
    await r.clock.advance(250);
    await r.clock.advance(250);
    expect(r.logs.a.filter(e => e.type === 'persist' && e.phase === 'failed').length).toBe(3);
    expect(r.logs.a.some(e => e.type === 'failed' && e.reason === 'store')).toBe(true);
    expect(r.logs.a.some(e => e.type === 'sent' && e.kind === 'take')).toBe(false);
    expect(await waiting).toBe('failed');
    expect(r.a.current).toBeUndefined();
    r.close();
  });

  test('command admission is bounded and keeps the order of what it accepted', async () => {
    const r = await pair(new ManualClock(), { maxCommands: 2 });
    r.stores.a.hold = true;
    await r.a.command('take', { command: 'take', state: null });
    const one = r.a.command('publish', { command: 'publish', id: 'AAAAAAAAAAAAAAAAAAAAAA', payload: btoa('1') });
    const two = r.a.command('publish', { command: 'publish', id: 'AQAAAAAAAAAAAAAAAAAAAA', payload: btoa('2') });
    let code: string | undefined;
    try { await r.a.command('publish', { command: 'publish', id: 'AgAAAAAAAAAAAAAAAAAAAA', payload: btoa('3') }); } catch (error) { code = (error as CellHostError).code; }
    expect(code).toBe('commandQueueFull');
    r.stores.a.release();
    await one; await two;
    await settle();
    const messages = r.logs.a.filter(e => e.type === 'session' && e.event.event === 'message').map(e => (e as unknown as { event: { payload: string } }).event.payload);
    expect(messages).toEqual([btoa('1'), btoa('2')]);
    r.close();
  });

  // The receiver's side of revocation, at unit level (the end-to-end test shows it over the home's wire): a frame the
  // member sealed under the old head, arriving after the receiver installed the new one. The frame is taken before the
  // revocation because the member's own session follows the shared store and would stop sending once it sees it.
  test('after a new head that removes a member, its frames are dropped and change nothing', async () => {
    const r = await pair();
    const third = await Device.make({ medium: first.medium, namespaces: [NS] });
    await third.session.restore();
    await approveByScan(third.session, first.session);
    await third.session.refresh();
    await second.session.refresh();
    const thirdHost = await SessionCellHost.open({ account: accountOf(third.session), carrier: r.carrier.for(), namespace: NS, cell: CELL, store: new TestStore(), clock: r.clock });
    await settle();
    r.carrier.paused = true;
    await thirdHost.command('presence', { command: 'presence', payload: btoa('{"label":"Old phone"}') });
    const sealed = r.carrier.carried.filter(c => c.from === thirdHost).pop();
    expect(sealed).toBeDefined();
    thirdHost.close();
    await first.session.revoke(third.session.memberId!);
    await second.session.refresh();
    r.b.accountChanged();
    await settle();
    expect(r.logs.b.some(e => e.type === 'account')).toBe(true);
    const mark = r.logs.b.length;
    const view = r.b.current!.view_json();
    r.b.deliver(sealed!.frame);
    await settle();
    const judged = r.logs.b.slice(mark).filter(e => e.type === 'drop' || e.type === 'queued' || e.type === 'missed' || e.type === 'session');
    expect(judged.map(e => e.type)).toEqual(['drop']);
    expect(r.b.current!.view_json()).toBe(view);
    third.close();
    r.close();
  });

  test('inputs run in admission order: command, frame, command admitted from a listener run in that order', async () => {
    const r = await pair();
    await r.a.command('take', { command: 'take', state: null });
    await settle();
    // A frame from B, held back by the carrier so the test decides when it is delivered.
    r.carrier.paused = true;
    await r.b.command('presence', { command: 'presence', payload: btoa('{"label":"Hall"}') });
    const frame = r.carrier.carried[r.carrier.carried.length - 1]!.frame;
    let fired = false;
    r.a.on(e => {
      if (fired || e.type !== 'sent' || e.kind !== 'presence') return;
      fired = true;
      void r.a.command('publish', { command: 'publish', id: 'AAAAAAAAAAAAAAAAAAAAAA', payload: btoa('1') });
      r.a.deliver(frame);
      void r.a.command('publish', { command: 'publish', id: 'AQAAAAAAAAAAAAAAAAAAAA', payload: btoa('2') });
    });
    const mark = r.logs.a.length;
    await r.a.command('presence', { command: 'presence', payload: btoa('{"label":"Desk"}') });
    await settle();
    const order = r.logs.a.slice(mark).map(shape).filter(x => x === 'sent:msg' || x === 'event:presenceChanged');
    expect(order).toEqual(['sent:msg', 'event:presenceChanged', 'sent:msg']);
    r.close();
  });

  test('behind a write: a held command keeps its place among commands; a later frame runs at the acknowledgement', async () => {
    const r = await pair();
    r.carrier.paused = true;
    await r.b.command('presence', { command: 'presence', payload: btoa('{"label":"Hall"}') });
    const frame = r.carrier.carried[r.carrier.carried.length - 1]!.frame;
    r.stores.a.hold = true;
    await r.a.command('take', { command: 'take', state: null });
    const mark = r.logs.a.length;
    const one = r.a.command('publish', { command: 'publish', id: 'AAAAAAAAAAAAAAAAAAAAAA', payload: btoa('1') });
    r.a.deliver(frame);
    const two = r.a.command('publish', { command: 'publish', id: 'AQAAAAAAAAAAAAAAAAAAAA', payload: btoa('2') });
    await settle();
    r.stores.a.release();
    await one; await two;
    await settle();
    const order = r.logs.a.slice(mark).map(shape).filter(x => ['commandHeld', 'queued', 'persist:stored', 'event:becameHolder', 'event:presenceChanged', 'sent:msg'].includes(x));
    expect(order).toEqual(['commandHeld', 'queued', 'persist:stored', 'event:becameHolder', 'event:presenceChanged', 'sent:msg', 'sent:msg']);
    r.close();
  });

  test('a write that never settles counts as failed at its deadline, and the cell fails after the attempts', async () => {
    const clock = new ManualClock();
    const r = await pair(clock, { persistAttempts: 3, persistTimeoutMs: 1_000 });
    (r.a as unknown as { store: { save(): Promise<void> } }).store = { save: () => new Promise<void>(() => {}) } as never;
    await r.a.command('take', { command: 'take', state: null });
    await settle();
    await clock.advance(999);
    expect(r.logs.a.filter(e => e.type === 'persist' && e.phase === 'failed').length).toBe(0);
    await clock.advance(1);
    expect(r.logs.a.filter(e => e.type === 'persist' && e.phase === 'failed').map(e => ((e as { error: { code: string } }).error).code)).toEqual(['timeout']);
    await clock.advance(250 + 1_000 + 250 + 1_000);
    expect(r.logs.a.some(e => e.type === 'failed' && e.reason === 'store')).toBe(true);
    expect(r.logs.a.some(e => e.type === 'sent' && e.kind === 'take')).toBe(false);
    r.close();
  });

  test('one save at a time: an overdue attempt is waited for, a late success is saved again, and the store ends with the latest claim', async () => {
    const clock = new ManualClock();
    const r = await pair(clock, { persistTimeoutMs: 1_000 });
    const store = r.stores.a;
    const before = store.writes.length;
    store.hang = 1;
    await r.a.command('take', { command: 'take', state: null });
    await settle();
    await clock.advance(1_000);
    // Attempt A is overdue: counted as failed, and no other save is issued while it is in flight.
    expect(r.logs.a.filter(e => e.type === 'persist' && e.phase === 'failed').length).toBe(1);
    expect(store.writes.length - before).toBe(1);
    await clock.advance(3_000);
    expect(store.writes.length - before).toBe(1);
    // A settles late: not acknowledged; the claim is saved again (B) under the next fence, and B is acknowledged.
    store.hung.shift()!();
    await settle();
    await clock.advance(0);
    const stored = r.logs.a.filter(e => e.type === 'persist' && e.phase === 'stored').length;
    expect(stored).toBe(1);
    expect(store.writes.length - before).toBe(2);
    // A later claim C (the holder releases): the store ends with C, under the greatest fence.
    await r.a.command('release', { command: 'release' });
    await settle();
    expect(JSON.parse(store.value!).released).toBe(true);
    expect(store.maxInflight).toBe(1);
    const fences = store.fences.map(f => [f.generation, f.seq]);
    for (let k = 1; k < fences.length; k++) expect(fences[k]![0]! > fences[k - 1]![0]! || (fences[k]![0] === fences[k - 1]![0] && fences[k]![1]! > fences[k - 1]![1]!)).toBe(true);
    r.close();
  });

  test('across a replacement instance: an old instance\'s save that settles late is refused and the newer claim stays', async () => {
    const clock = new ManualClock();
    const carrier = new LoopCarrier();
    const store = new TestStore(undefined, (run, ms) => { clock.setTimer(run, ms); });
    const options = { account: accountOf(first.session), carrier: carrier.for(), namespace: NS, cell: CELL, store, clock, persistTimeoutMs: 1_000 };
    const old = await SessionCellHost.open(options);
    store.hang = 1;
    await old.command('take', { command: 'take', state: null });
    await settle();
    old.close();
    // A new instance opens from the same store while the old one's save is still pending.
    const replacement = await SessionCellHost.open({ ...options, carrier: carrier.for() });
    await replacement.command('take', { command: 'take', state: null });
    await settle();
    await clock.advance(1_000);
    await replacement.command('release', { command: 'release' });
    await settle();
    const newest = store.value;
    expect(JSON.parse(newest!).released).toBe(true);
    store.hung.shift()!();
    await settle();
    expect(store.refused).toBe(1);
    expect(store.value).toBe(newest);
    replacement.close();
  });

  test('an instance whose fence reservation is refused does not open', async () => {
    const store = new TestStore();
    store.save = async () => 'stale';
    const carrier = new LoopCarrier();
    let failed: unknown;
    try { await SessionCellHost.open({ account: accountOf(first.session), carrier, namespace: NS, cell: CELL, store, clock: new ManualClock() }); } catch (error) { failed = error; }
    expect((failed as CellHostError).code).toBe('superseded');
    expect(carrier.cells.size).toBe(0);
  });

  test('close and failure cancel the retry and deadline timers', async () => {
    for (const ending of ['close', 'fail'] as const) {
      const clock = new ManualClock();
      const store = new TestStore(undefined, (run, ms) => { clock.setTimer(run, ms); });
      const host = await SessionCellHost.open({ account: accountOf(first.session), carrier: new LoopCarrier().for(), namespace: NS, cell: CELL, store, clock,
        persistAttempts: 2, persistTimeoutMs: 1_000 });
      store.failures = 1; store.hang = 1;
      await host.command('take', { command: 'take', state: null });
      await settle();
      // The first attempt failed: a retry timer waits; then the second hangs under a deadline.
      if (ending === 'close') {
        host.close();
      } else {
        await clock.advance(250);
        await clock.advance(1_000);
        expect(host.state).toBe('failed');
      }
      expect(clock.pending).toBe(0);
      expect(store.maxInflight).toBe(1);
      host.close();
    }
  });

  test('the fence check runs every beat, even while a write is in flight, and a write of its own is not taken for another instance', async () => {
    const clock = new ManualClock();
    const r = await pair(clock);
    r.stores.a.hold = true;
    await r.a.command('take', { command: 'take', state: null });
    const reads = r.stores.a.fenceReads;
    await clock.advance(5_000 * 3);
    expect(r.stores.a.fenceReads - reads).toBe(3);
    expect(r.a.state).toBe('open');
    r.stores.a.release();
    await settle();
    await clock.advance(5_000);
    expect(r.a.state).toBe('open');
    r.close();
  });

  test('fence checks that keep failing, or never answer, fail the cell closed three beats after the first miss; one miss alone does not', async () => {
    for (const mode of ['reject', 'hang', 'once'] as const) {
      const clock = new ManualClock();
      const r = await pair(clock);
      // The first check reads one beat after the open; from then on, one read a beat.
      const opened = clock.mono;
      if (mode === 'reject') r.stores.a.fenceFailures = 3;
      if (mode === 'once') r.stores.a.fenceFailures = 1;
      if (mode === 'hang') r.stores.a.fenceHang = true;
      let failedAt: number | undefined;
      r.a.on(e => { if (e.type === 'failed' && failedAt === undefined) failedAt = clock.mono; });
      for (let k = 0; k < 8; k++) await clock.advance(1_000);
      for (let k = 0; k < 40; k++) await clock.advance(1_000);
      const failed = r.logs.a.find(e => e.type === 'failed');
      if (mode === 'once') { expect(failed).toBeUndefined(); r.close(); continue; }
      expect({ mode, reason: (failed as { reason?: string } | undefined)?.reason }).toEqual({ mode, reason: 'store' });
      const firstRead = opened + 5_000;
      // A rejected read is a miss at once (reads at beats 1, 2 and 3); an unanswered one at the end of its beat.
      expect({ mode, elapsed: failedAt! - firstRead }).toEqual({ mode, elapsed: mode === 'hang' ? 15_000 : 10_000 });
      r.close();
    }
  });

  describe('closing after a leave', () => {
    const take = async (r: Awaited<ReturnType<typeof pair>>): Promise<void> => {
      await r.a.command('take', { command: 'take', state: btoa('anchor-0') });
      await settle();
      expect(r.a.current?.is_holder()).toBe(true);
    };
    test('leave() closes only once the release is written and the bye sent', async () => {
      const r = await pair();
      await take(r);
      r.stores.a.hold = true;
      const mark = r.logs.a.length;
      let left: string | undefined;
      void r.a.leave().then(x => { left = x; });
      await settle();
      expect([left, r.a.state, r.logs.a.slice(mark).some(e => e.type === 'sent' && e.kind === 'bye')]).toEqual([undefined, 'open', false]);
      r.stores.a.release();
      for (let i = 0; i < 20 && !left; i++) await settle();
      const after = r.logs.a.slice(mark);
      expect([left, r.a.state]).toEqual(['released', 'closed']);
      expect(after.some(e => e.type === 'persist' && e.phase === 'stored')).toBe(true);
      expect(after.some(e => e.type === 'sent' && e.kind === 'bye')).toBe(true);
      r.close();
    });
    test('leave() with a write that never settles returns at persistTimeoutMs', async () => {
      const r = await pair();
      await take(r);
      r.stores.a.hang = 1;
      let left: string | undefined;
      void r.a.leave().then(x => { left = x; });
      await settle();
      await r.clock.advance(9_999); await settle();
      expect([left, r.a.state]).toEqual([undefined, 'open']);
      await r.clock.advance(1); await settle();
      expect([left, r.a.state]).toEqual(['closedBeforeWritten', 'closed']);
      for (const h of r.stores.a.hung.splice(0)) h();
      r.close();
    });
    test('closeWhenWritten waits for the release to be written, so the bye is sent before the host closes', async () => {
      const r = await pair();
      await take(r);
      r.stores.a.hold = true;
      await r.a.command('leave', { command: 'leave' });
      const mark = r.logs.a.length;
      const closing = r.a.closeWhenWritten();
      await settle();
      expect([r.a.state, r.logs.a.slice(mark).some(e => e.type === 'sent' && e.kind === 'bye')]).toEqual(['open', false]);
      r.stores.a.release();
      expect(await closing).toBe('written');
      expect([r.a.state, r.logs.a.slice(mark).some(e => e.type === 'sent' && e.kind === 'bye')]).toEqual(['closed', true]);
      r.close();
    });
    test('a write that does not finish: closeWhenWritten closes at persistTimeoutMs and says the release may not be out', async () => {
      const r = await pair();
      await take(r);
      r.stores.a.hang = 1;
      await r.a.command('leave', { command: 'leave' });
      let result: string | undefined;
      void r.a.closeWhenWritten().then(x => { result = x; });
      await r.clock.advance(9_999);
      expect([result, r.a.state]).toEqual([undefined, 'open']);
      await r.clock.advance(1);
      await settle();
      expect([result, r.a.state, r.logs.a.some(e => e.type === 'sent' && e.kind === 'bye')]).toEqual(['timedOut', 'closed', false]);
      for (const h of r.stores.a.hung.splice(0)) h();
      r.close();
    });
    test('a fence lost during the release: closeWhenWritten answers ended as soon as the host fails', async () => {
      const r = await pair(new ManualClock(), { persistTimeoutMs: 600_000 });
      await take(r);
      r.stores.a.hold = true;
      await r.a.command('leave', { command: 'leave' });
      let result: string | undefined;
      void r.a.closeWhenWritten().then(x => { result = x; });
      // Another instance takes the store: the next fence check (one a beat) finds its fence.
      r.stores.a.heldFence = { generation: 999, seq: 0 };
      await r.clock.advance(5_000);
      await settle();
      expect([result, r.a.state]).toEqual(['ended', 'failed']);
      r.stores.a.release();
      r.close();
    });
  });

  test('with reportSteps, every endpoint step is reported with its view before its events, and only then', async () => {
    const carrier = new LoopCarrier();
    const clock = new ManualClock();
    const log: CellHostEvent[] = [];
    const quiet: CellHostEvent[] = [];
    const host = await SessionCellHost.open({ account: accountOf(first.session), carrier: carrier.for(), namespace: NS, cell: CELL, store: new TestStore(undefined, (run, ms) => { clock.setTimer(run, ms); }), clock, reportSteps: true }, e => log.push(e));
    const other = await SessionCellHost.open({ account: accountOf(second.session), carrier: carrier.for(), namespace: NS, cell: CELL, store: new TestStore(undefined, (run, ms) => { clock.setTimer(run, ms); }), clock }, e => quiet.push(e));
    await settle();
    await host.command('take', { command: 'take', state: btoa('anchor-0') });
    await settle();
    host.linkUp();
    await clock.advance(6_000);
    const kinds = log.filter(e => e.type === 'step' || e.type === 'session').map(e => e.type);
    // No event comes before the first step; every endpoint call is one step; a step with no events is reported too.
    expect(kinds[0]).toBe('step');
    expect(kinds.filter(k => k === 'step').length).toBeGreaterThanOrEqual(host.stats.calls);
    expect(kinds.some((k, i) => k === 'step' && kinds[i + 1] === 'step')).toBe(true);
    // A view is the endpoint's after its step: the first one after the take says this member holds.
    const afterTake = log.findIndex(e => e.type === 'session' && e.event.event === 'becameHolder');
    const view = [...log.slice(0, afterTake)].reverse().find(e => e.type === 'step');
    expect(view?.type === 'step' && view.view.isHolder).toBe(true);
    // Without the option, nothing is reported per step.
    expect(quiet.some(e => e.type === 'step')).toBe(false);
    host.close(); other.close();
  });
});
