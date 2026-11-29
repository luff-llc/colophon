// Fakes for the now-playing adapter's tests: a manual clock, a fake machine that records every input it is given and
// answers with steps the test scripts, and a fake cell host whose reports the test sends and whose commands it settles.
import { glue } from '../src/session/index.js';
import type { CellHostEvent, CellHostOptions, CellViewValue, HostClock } from '../src/hosts/index.js';
import { NowPlayingSession, type NowPlayingEvent, type NowPlayingOptions } from '../src/listening/index.js';

/** Lets promise callbacks and queued microtasks run. */
export async function settle(rounds = 40): Promise<void> { for (let i = 0; i < rounds; i++) await Promise.resolve(); }

/** A clock the test moves. Timers fire, in due order, only inside `advance`; `throttled` holds them back (a hidden tab). */
export class ManualClock implements HostClock {
  mono = 10_000;
  wall = 1_800_000_000_000;
  throttled = false;
  private timers: { at: number; run: () => void; id: number }[] = [];
  private nextId = 0;
  monoMs(): number { return this.mono; }
  wallMs(): number { return this.wall; }
  setTimer(run: () => void, ms: number): () => void {
    const id = this.nextId++;
    this.timers.push({ at: this.mono + Math.max(0, ms), run, id });
    return () => { this.timers = this.timers.filter(t => t.id !== id); };
  }
  async advance(ms: number): Promise<void> {
    const end = this.mono + ms;
    for (;;) {
      this.timers.sort((a, b) => a.at - b.at || a.id - b.id);
      const t = this.timers[0];
      if (this.throttled || !t || t.at > end) break;
      this.timers.shift();
      this.wall += t.at - this.mono; this.mono = t.at;
      t.run();
      await settle();
    }
    this.wall += end - this.mono; this.mono = end;
    await settle();
  }
  get pending(): number { return this.timers.length; }
}

const K = glue.NowPlayingEffectKind;
/** An effect as the machine gives it (plain values, as `plain()` makes them). */
export interface FakeEffect { kind: glue.NowPlayingEffectKind; json: string; commandId?: bigint; command?: string; commandJson?: string; member?: string; bytes: Uint8Array; request?: bigint; read?: bigint; deadlineMs?: bigint }
export interface FakeStep { effects: FakeEffect[]; request?: bigint; nextDeadline?: bigint }
const effect = (kind: glue.NowPlayingEffectKind, json: Record<string, unknown>, extra: Partial<FakeEffect> = {}): FakeEffect => ({ kind, json: JSON.stringify(json), bytes: new Uint8Array(), ...extra });
export const fx = {
  cell: (id: number, command: Record<string, unknown> & { command: string }): FakeEffect =>
    effect(K.Cell, { effect: 'cell', id, command }, { commandId: BigInt(id), command: command.command, commandJson: JSON.stringify(command) }),
  pause: (reason: Record<string, unknown>): FakeEffect => effect(K.PausePlayer, { effect: 'pausePlayer', reason }),
  read: (read: number, deadline: number): FakeEffect => effect(K.ReadPosition, { effect: 'readPosition', read, deadlineMs: deadline }, { read: BigInt(read), deadlineMs: BigInt(deadline) }),
  resolved: (request: number, outcome: Record<string, unknown>): FakeEffect => effect(K.Resolved, { effect: 'resolved', request, outcome }, { request: BigInt(request) }),
  passFailed: (to: string, reason: string): FakeEffect => effect(K.PassFailed, { effect: 'passFailed', to: { id: to, isThisDevice: false }, reason }),
  otherState: (from: string): FakeEffect => effect(K.OtherState, { effect: 'otherState', from: { id: from, isThisDevice: false } }),
  availability: (availability: Record<string, unknown>): FakeEffect => effect(K.AvailabilityChanged, { effect: 'availabilityChanged', availability }),
  state: (): FakeEffect => effect(K.StateChanged, { effect: 'stateChanged' }),
  close: (): FakeEffect => effect(K.CloseCell, { effect: 'closeCell' }),
};

/** One input as the fake machine received it: its name and its arguments, the record ones read into plain values. */
export interface Input { name: string; args: unknown[] }
const readRecord = (v: unknown): unknown => {
  if (v instanceof glue.NowPlayingCellView) return { holder: v.holder, isHolder: v.is_holder, gated: v.gated, entitled: v.entitled, canWrite: v.can_write };
  if (v instanceof glue.NowPlayingPlayback) return { episode: v.episode, show: v.show, positionMs: Number(v.position_ms), ratePermille: Number(v.rate_permille), playing: v.playing };
  if (typeof v === 'bigint') return Number(v);
  return v;
};

/** A machine that records its inputs (except `now`) and answers with what `respond` gives (no effects by default). */
export class FakeCore {
  readonly inputs: Input[] = [];
  state: Record<string, unknown> = { availability: { kind: 'unavailable', reason: { kind: 'starting' } }, isHolder: false, gated: false, holderLapsed: false, requesting: false, writesPassiveProgress: true };
  anchor: Uint8Array | undefined;
  retry = false;
  nextRequest = 1;
  /** The step for an input; `undefined` is a step with no effects. */
  respond: (input: Input) => FakeStep | undefined = () => undefined;
  /** Thrown by `update`, once. */
  updateError: unknown;
  private step(name: string, ...args: unknown[]): FakeStep {
    // The last argument of every step call is `now`; it is recorded apart.
    const input: Input = { name, args: args.slice(0, -1).map(readRecord) };
    this.inputs.push(input);
    const s = this.respond(input) ?? { effects: [] };
    return name === 'request_playback' && s.request === undefined ? { ...s, request: BigInt(this.nextRequest++) } : s;
  }
  opened(...a: unknown[]): FakeStep { return this.step('opened', ...a); }
  open_failed(...a: unknown[]): FakeStep { return this.step('open_failed', ...a); }
  cell_view(...a: unknown[]): FakeStep { return this.step('cell_view', ...a); }
  cell_event(...a: unknown[]): FakeStep { return this.step('cell_event', ...a); }
  cell_failed(...a: unknown[]): FakeStep { return this.step('cell_failed', ...a); }
  command_result(...a: unknown[]): FakeStep { return this.step('command_result', ...a); }
  stream(...a: unknown[]): FakeStep { return this.step('stream', ...a); }
  update(...a: unknown[]): FakeStep {
    if (this.updateError !== undefined) { const e = this.updateError; this.updateError = undefined; throw e; }
    return this.step('update', ...a);
  }
  request_playback(...a: unknown[]): FakeStep { return this.step('request_playback', ...a); }
  cancel_request(...a: unknown[]): FakeStep { return this.step('cancel_request', ...a); }
  position_read(...a: unknown[]): FakeStep { return this.step('position_read', ...a); }
  position_nothing_loaded(...a: unknown[]): FakeStep { return this.step('position_nothing_loaded', ...a); }
  position_failed(...a: unknown[]): FakeStep { return this.step('position_failed', ...a); }
  tick(...a: unknown[]): FakeStep { return this.step('tick', ...a); }
  resumed(...a: unknown[]): FakeStep { return this.step('resumed', ...a); }
  leave(...a: unknown[]): FakeStep { return this.step('leave', ...a); }
  close(...a: unknown[]): FakeStep { return this.step('close', ...a); }
  set_handoff_policy(p: glue.NowPlayingHandoffPolicy): void { this.inputs.push({ name: 'set_handoff_policy', args: [p] }); }
  set_position_provider(p: boolean): void { this.inputs.push({ name: 'set_position_provider', args: [p] }); }
  state_json(): string { return JSON.stringify(this.state); }
  local_anchor(): Uint8Array | undefined { return this.anchor; }
  can_retry(): boolean { return this.retry; }
  named(name: string): Input[] { return this.inputs.filter(i => i.name === name); }
  get names(): string[] { return this.inputs.map(i => i.name); }
}

/** A cell host whose reports the test sends (`report`) and whose commands it settles (`settleCommand`). */
export class FakeHost {
  readonly commands: { name: string; command: Record<string, unknown>; resolve(): void; reject(error: unknown): void }[] = [];
  closed = 0;
  /** Commands settle at once (true) or when the test settles them. */
  auto = true;
  /** The host's own bound on a command (none: the adapter's default). */
  commandTimeoutMs?: number;
  constructor(readonly listener: (event: CellHostEvent) => void) {}
  command(name: string, command: Record<string, unknown>): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      this.commands.push({ name, command, resolve, reject });
      if (this.auto) resolve();
    });
  }
  close(): void { this.closed++; }
  report(event: CellHostEvent): void { this.listener(event); }
  joined(view: CellViewValue = VIEW, persisted?: string, state?: Uint8Array): void {
    this.report({ type: 'joined', view, ...(persisted !== undefined ? { persisted } : {}), ...(state ? { state } : {}) });
  }
}
export const VIEW: CellViewValue = { isHolder: false, gated: false, entitled: true, canWrite: true };

export const ME = 'a'.repeat(64);
export const OTHER = 'b'.repeat(64);

export interface Rig { session: NowPlayingSession; core: FakeCore; hosts: FakeHost[]; host: FakeHost; clock: ManualClock; events: NowPlayingEvent[] }

/** A session over a fake machine and fake hosts; `join` (default) makes the first host report its join. */
export async function rig(options: Partial<NowPlayingOptions> = {}, extra: { join?: boolean; openError?: unknown; makeError?: unknown; core?: FakeCore; listen?: boolean } = {}): Promise<Rig> {
  const clock = new ManualClock();
  const core = extra.core ?? new FakeCore();
  const hosts: FakeHost[] = [];
  const session = await NowPlayingSession.openWith({
    member: ME, clock, streamLive: true, options: { label: 'Kitchen iPad', ...options },
    make: () => { if (extra.makeError !== undefined) throw extra.makeError; return {} as CellHostOptions; },
    core: () => core as unknown as ReturnType<NonNullable<Parameters<typeof NowPlayingSession.openWith>[0]['core']>>,
    openHost: async (_o, listener) => {
      if (extra.openError !== undefined) throw extra.openError;
      const h = new FakeHost(listener); hosts.push(h);
      if (extra.join !== false) h.joined();
      return h;
    },
  });
  const events: NowPlayingEvent[] = [];
  if (extra.listen !== false) session.on(e => events.push(e));
  await settle();
  return { session, core, hosts, get host() { return hosts[hosts.length - 1] as FakeHost; }, clock, events };
}
