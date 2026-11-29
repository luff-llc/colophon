/**
 * The `listening.podcasts/now-playing` cell for a web player (sessions §S12, docs/now-playing.md §10): this device is
 * playing episode E at position P; another device can continue from exactly there, and this one pauses.
 *
 * `NowPlayingSession` is an adapter over the core's machine, `NowPlayingCore` (docs/now-playing-core.md). It decides
 * nothing: it delivers every input the contract lists (the endpoint's view after every step, then that step's events,
 * the cell host's failures and command results, the stream's state, the app's calls, the player's readings, timer
 * expiries, the page's resumption) and carries out the machine's effects strictly in order. Every call into the
 * machine runs on one serial queue, one at a time, never inside another; what an effect makes the app do (a listener
 * that calls `update` from its `pause` handler) runs after the step being carried out.
 *
 * What stays here is platform work: the cell host and stream wiring, the timer armed from `next_deadline`, the
 * position provider, per-caller cancellation (`AbortSignal`), events kept until a listener is added, and the page life
 * cycle (`browser.ts`).
 */
import { glue, plain } from '../session/wasm.js';
import { codingError, NowPlayingCodingError } from './anchor.js';
import type { HostAccount } from '../hosts/account.js';
import { SessionCellHost, type CellHostEvent, type CellHostOptions, type CellViewValue } from '../hosts/cell-host.js';
import type { ClaimStore } from '../hosts/claim-store.js';
import { Deadline, systemClock, type HostClock } from '../hosts/clock.js';
import type {
  NowPlayingEvent, NowPlayingHandoffPolicy, NowPlayingOptions, NowPlayingPlayback, NowPlayingPositionProvider, NowPlayingRequestOutcome, NowPlayingState,
} from './types.js';

/** What the kit reads of the stream: whether it is live, and its status changes (`HomeStreamHost` provides this). */
export interface NowPlayingStream {
  readonly live: boolean;
  on(listener: (event: { type: string }) => void): () => void;
}

/** How `NowPlayingSession.open` reaches the account, the stream and the store. */
export interface NowPlayingOpenParams {
  /** The member's host account (`accountOf(session)`). */
  account: HostAccount;
  /** The home stream carrying the cell (`HomeStreamHost`, started). */
  stream: NowPlayingStream & CellHostOptions['carrier'];
  /**
   * Where the cell's claim is kept durably: in a browser, `privateClaimStore(new IndexedDBPrivateStore(...), NowPlayingSession.storeName)`.
   * Every tab of the app on this device must use the same one (the store's fence makes one tab supersede another).
   */
  store: ClaimStore;
  options: NowPlayingOptions;
  /** Default `systemClock` (`performance.now()` and `setTimeout`). */
  clock?: HostClock;
}

/** The machine as the adapter calls it (`glue.NowPlayingCore`; tests may give a fake). */
export type NowPlayingCoreLike = Pick<glue.NowPlayingCore,
  'opened' | 'open_failed' | 'cell_view' | 'cell_event' | 'cell_failed' | 'command_result' | 'stream' | 'update' | 'request_playback' | 'cancel_request'
  | 'position_read' | 'position_nothing_loaded' | 'position_failed' | 'tick' | 'resumed' | 'leave' | 'close' | 'set_handoff_policy' | 'set_position_provider'
  | 'state_json' | 'local_anchor' | 'can_retry'>;
/** The cell host as the adapter uses it (`SessionCellHost`). */
export interface NowPlayingHost {
  command(name: string, command: Record<string, unknown>): Promise<void>;
  close(): void;
  /** Closes after the write in progress completes, so what it held back (a leaving holder's `bye`) is sent first. */
  closeWhenWritten?(): Promise<void>;
}

/** `openWith`: any carrier, store and clock (tests, custom carriers). */
export interface NowPlayingOpenWithParams {
  member: string;
  options: NowPlayingOptions;
  /** The cell host's options (the adapter sets its namespace, cell name, clock, policy and join state). Thrown errors show as `couldNotJoin`. */
  make: () => Promise<CellHostOptions> | CellHostOptions;
  clock?: HostClock;
  /** The stream, when there is one; otherwise `streamLive` is its state, changed with `streamChanged`. */
  stream?: NowPlayingStream;
  streamLive?: boolean;
  /** Makes the machine (default `new glue.NowPlayingCore`). */
  core?: (member: string, policyJson: string, options: glue.NowPlayingOptions, restored: Uint8Array | undefined, seed: Uint8Array) => NowPlayingCoreLike;
  /** Opens the cell host (default `SessionCellHost.open`). */
  openHost?: (options: CellHostOptions, listener: (event: CellHostEvent) => void) => Promise<NowPlayingHost>;
}

/** `NowPlayingEffect`, as plain values. */
interface EffectValue {
  kind: glue.NowPlayingEffectKind; json: string; commandId?: bigint; command?: string; commandJson?: string; member?: string; bytes: Uint8Array;
  request?: bigint; read?: bigint; deadlineMs?: bigint;
}
interface StepValue { effects: EffectValue[]; request?: bigint; nextDeadline?: bigint }

const describe = (error: unknown): string => error instanceof Error ? `${error.name}: ${error.message}` : String(error);
const codeOf = (error: unknown): string | undefined => {
  const c = (error as { code?: unknown } | null)?.code;
  return typeof c === 'string' ? c : undefined;
};
/** The core's refusal of a member without a `records` entry for the namespace (`denied:notGranted`). */
const notGranted = (error: unknown): boolean => {
  const e = error as { kind?: unknown; reason?: unknown } | null;
  return codeOf(error) === 'denied:notGranted' || (e?.kind === 'Denied' && e.reason === 'notGranted');
};
const big = (ms: number): bigint => BigInt(Math.max(0, Math.floor(ms)));
const optionalBig = (ms: number | undefined): bigint | undefined => ms === undefined ? undefined : big(ms);
const handoff = (p: NowPlayingHandoffPolicy): glue.NowPlayingHandoffPolicy => p === 'never' ? glue.NowPlayingHandoffPolicy.Never : glue.NowPlayingHandoffPolicy.Automatic;
/** The playback as the core's record. A number a u64 cannot hold is refused as the core would refuse it (`outOfRange`). */
function playbackValue(p: NowPlayingPlayback): glue.NowPlayingPlayback {
  const u = (v: number): bigint => { if (!Number.isSafeInteger(v) || v < 0) throw new NowPlayingCodingError('outOfRange'); return BigInt(v); };
  return new glue.NowPlayingPlayback(p.episode, p.show, u(p.positionMs), u(p.ratePermille ?? 1_000), p.playing);
}
const viewValue = (v: CellViewValue): glue.NowPlayingCellView => new glue.NowPlayingCellView(v.holder, v.isHolder, v.gated, v.entitled, v.canWrite);

export class NowPlayingSession {
  /** The cell's namespace and name. */
  static readonly namespace = 'listening.podcasts';
  static readonly cellName = 'now-playing';
  /** The claim store's record name for this cell. */
  static readonly storeName = 'listening.podcasts/now-playing';

  /** This device's member ID. */
  readonly member: string;
  private readonly core: NowPlayingCoreLike;
  private readonly clock: HostClock;
  private readonly make: () => Promise<CellHostOptions> | CellHostOptions;
  private readonly openHost: (options: CellHostOptions, listener: (event: CellHostEvent) => void) => Promise<NowPlayingHost>;
  private readonly policy: string | undefined;
  private provider: NowPlayingPositionProvider | undefined;
  private policyChoice: NowPlayingHandoffPolicy;
  private host: NowPlayingHost | undefined;
  /** Bumped for every cell host opened or dropped: events and results from an older one are not delivered. */
  private generation = 0;
  private readonly timer: Deadline;
  private due: number | undefined;
  private readonly jobs: (() => void)[] = [];
  private running = false;
  private ended = false;
  private current: NowPlayingState;
  private readonly stateListeners = new Set<(state: NowPlayingState) => void>();
  private readonly eventListeners = new Set<(event: NowPlayingEvent) => void>();
  private undelivered: NowPlayingEvent[] = [];
  /** Callers of `requestPlayback()` by the machine's request ID. */
  private readonly waiting = new Map<bigint, (outcome: NowPlayingRequestOutcome) => void>();
  private readonly closedWaiters: (() => void)[] = [];
  private streamToken: (() => void) | undefined;
  /** `leave()` was called: the cell host closes after its last write instead of at once. */
  private leaving = false;

  // Opening

  /**
   * Opens the cell for `account` over `stream`, with its claim in `store`. It rejects only for a label or kept anchor
   * the core refuses; any failure to join shows in `state.availability`, and local playback goes on.
   */
  static async open(params: NowPlayingOpenParams): Promise<NowPlayingSession> {
    const { account, stream, store, options } = params;
    return NowPlayingSession.openWith({
      member: account.member, options, stream, ...(params.clock ? { clock: params.clock } : {}),
      make: () => ({ account, carrier: stream, namespace: NowPlayingSession.namespace, cell: NowPlayingSession.cellName, store }),
    });
  }

  /** Opens the cell with any carrier, store and clock (`make`), for tests and custom carriers. */
  static async openWith(params: NowPlayingOpenWithParams): Promise<NowPlayingSession> {
    const s = new NowPlayingSession(params);
    if (params.stream) {
      const stream = params.stream;
      s.streamToken = stream.on(event => { if (event.type === 'status') s.streamChanged(safeLive(stream)); });
    }
    await s.join();
    return s;
  }

  private constructor(params: NowPlayingOpenWithParams) {
    const o = params.options;
    this.member = params.member;
    this.clock = params.clock ?? systemClock;
    this.make = params.make;
    this.openHost = params.openHost ?? ((options, listener) => SessionCellHost.open(options, listener));
    this.policy = o.cellPolicy;
    this.provider = o.positionProvider;
    this.policyChoice = o.handoffPolicy ?? 'automatic';
    const live = params.stream ? safeLive(params.stream) : (params.streamLive ?? true);
    const options = new glue.NowPlayingOptions(o.label, handoff(this.policyChoice), o.positionProvider !== undefined, live,
      optionalBig(o.maximumProjectionMs), optionalBig(o.republishMs), optionalBig(o.requestTimeoutMs), optionalBig(o.positionTimeoutMs), optionalBig(o.pingMs));
    const seed = crypto.getRandomValues(new Uint8Array(16));
    const makeCore = params.core ?? ((member, policy, opts, restored, idSeed) => new glue.NowPlayingCore(member, policy, opts, restored, idSeed));
    try {
      this.core = makeCore(this.member, this.policy ?? glue.session_default_policy(), options, o.restoredAnchor, seed);
    } catch (error) {
      throw codingError(error);
    } finally {
      seed.fill(0);
    }
    this.timer = new Deadline(this.clock, () => this.enqueue(() => this.carry(this.core.tick(this.now()))));
    this.current = this.readState();
  }

  /** What the app can show now (the machine's `state_json`). */
  get state(): NowPlayingState { return this.current; }
  /** Called after every change of `state`; returns the function that stops it. */
  subscribe(listener: (state: NowPlayingState) => void): () => void { this.stateListeners.add(listener); return () => { this.stateListeners.delete(listener); }; }
  /**
   * Called with every event, in order. `pause` is delivered before the role is handed over. Events that happen before
   * the first listener is added are kept and delivered to it, in order, when it is added.
   */
  on(listener: (event: NowPlayingEvent) => void): () => void {
    this.eventListeners.add(listener);
    const kept = this.undelivered;
    this.undelivered = [];
    for (const event of kept) { try { listener(event); } catch { /* a listener's failure is its own */ } }
    return () => { this.eventListeners.delete(listener); };
  }
  /** Reads the player at a handover (the machine asks with `ReadPosition`). */
  get positionProvider(): NowPlayingPositionProvider | undefined { return this.provider; }
  set positionProvider(provider: NowPlayingPositionProvider | undefined) {
    this.provider = provider;
    this.enqueue(() => this.core.set_position_provider(provider !== undefined));
  }
  /** What this device does when another device asks (it may be changed at any time). */
  get handoffPolicy(): NowPlayingHandoffPolicy { return this.policyChoice; }
  set handoffPolicy(policy: NowPlayingHandoffPolicy) {
    this.policyChoice = policy;
    this.enqueue(() => this.core.set_handoff_policy(handoff(policy)));
  }
  /** This device's anchor as canonical bytes: keep it, and pass it back as `restoredAnchor` after a reload. */
  keptAnchor(): Uint8Array | undefined { return this.core.local_anchor() ?? undefined; }

  /** Opens a cell host and delivers `opened` (or `open_failed`) to the machine. */
  private async join(): Promise<void> {
    const generation = ++this.generation;
    let o: CellHostOptions;
    try {
      o = { ...(await this.make()) };
    } catch (error) {
      this.enqueue(() => this.carry(this.core.open_failed(notGranted(error), describe(error), this.now())));
      return;
    }
    o.namespace = NowPlayingSession.namespace; o.cell = NowPlayingSession.cellName; o.clock = this.clock;
    o.reportSteps = true;
    if (this.policy !== undefined) o.policy = this.policy;
    o.state = () => this.core.local_anchor() ?? undefined;
    let joined = false;
    // Until the host is in hand (its commands are submitted to it), what it reports waits here, in order.
    let early: (() => void)[] | undefined = [];
    const deliver = (job: () => void): void => { if (early) early.push(job); else this.enqueue(job); };
    const listener = (event: CellHostEvent): void => {
      if (generation !== this.generation || this.ended) return;
      // Steps up to and including the open's own join are reflected in the view `opened` carries.
      if (event.type === 'joined') {
        joined = true;
        const view = event.view; const persisted = event.persisted; const state = event.state;
        deliver(() => this.carry(this.core.opened(viewValue(view), persisted, state, this.now())));
        return;
      }
      if (event.type === 'failed') { const reason = event.reason; deliver(() => this.carry(this.core.cell_failed(reason, this.now()))); return; }
      if (!joined) return;
      if (event.type === 'step') { const view = event.view; deliver(() => this.carry(this.core.cell_view(viewValue(view), this.now()))); }
      if (event.type === 'session') { const json = event.json; deliver(() => this.carry(this.core.cell_event(json, this.now()))); }
      // A hidden page's timers are throttled, its socket is not: every frame is a chance to run what is overdue.
      if ((event.type === 'sent' || event.type === 'session') && this.due !== undefined && this.clock.monoMs() >= this.due) {
        deliver(() => this.carry(this.core.tick(this.now())));
      }
    };
    try {
      const host = await this.openHost(o, listener);
      if (generation !== this.generation || this.ended) { host.close(); return; }
      this.host = host;
      const held = early; early = undefined;
      for (const job of held) this.enqueue(job);
    } catch (error) {
      early = undefined;
      if (generation !== this.generation || this.ended) return;
      this.enqueue(() => this.carry(this.core.open_failed(notGranted(error), describe(error), this.now())));
    }
  }

  /** Opens the cell again after it failed or could not be joined, when the machine allows it (`can_retry`). */
  async retry(): Promise<void> {
    if (this.ended || !this.core.can_retry()) return;
    this.dropHost();
    await this.join();
  }
  /**
   * Gives the role up and leaves: the machine pauses a holder first, answers every waiting request, reads the player,
   * publishes the stopped position and leaves. Resolves when the machine has closed the cell.
   */
  leave(): Promise<void> {
    if (this.ended) return Promise.resolve();
    const done = new Promise<void>(resolve => this.closedWaiters.push(resolve));
    this.leaving = true;
    this.enqueue(() => this.carry(this.core.leave(this.now())));
    return done;
  }
  /** Stops at once, as a page that is unloaded would. A holder is told to pause; every waiting request answers. */
  close(): void {
    if (this.ended) return;
    this.enqueue(() => this.carry(this.core.close(this.now())));
  }

  // What the app calls

  /**
   * Reports this device's playback (play, pause, seek, rate change, episode change, after a stall). Throws
   * `NowPlayingCodingError` for a value the core refuses, when called outside an event listener; called from inside
   * one it runs after the step being carried out, and a refused value changes nothing.
   */
  update(playback: NowPlayingPlayback): void {
    const p = playbackValue(playback);
    let refused: unknown;
    this.enqueue(() => {
      let step: glue.NowPlayingStep;
      try { step = this.core.update(p, this.now()); } catch (error) { refused = codingError(error); return; }
      this.carry(step);
    });
    if (refused !== undefined) throw refused;
  }

  /**
   * The user pressed Play on this device. Resolves to `play`, `playLocally`, `declined` or `cancelled`, as the machine
   * decides (docs/now-playing.md §4.1). Aborting `signal` answers `cancelled` for that caller alone; a signal that is
   * already aborted answers at once without a request (docs/now-playing-core.md §3).
   */
  requestPlayback(options: { signal?: AbortSignal } = {}): Promise<NowPlayingRequestOutcome> {
    const signal = options.signal;
    if (signal?.aborted) return Promise.resolve({ kind: 'cancelled' });
    return new Promise<NowPlayingRequestOutcome>(resolve => {
      if (this.ended) { resolve({ kind: 'playLocally', reason: { kind: 'closed' } }); return; }
      this.enqueue(() => {
        const step = this.core.request_playback(this.now());
        const id = step.request;
        if (id === undefined) { this.carry(step); resolve({ kind: 'cancelled' }); return; }
        const abort = (): void => { this.enqueue(() => this.carry(this.core.cancel_request(id, this.now()))); };
        this.waiting.set(id, outcome => { signal?.removeEventListener('abort', abort); resolve(outcome); });
        signal?.addEventListener('abort', abort, { once: true });
        this.carry(step);
      });
    });
  }
  /** Every waiting caller gets `cancelled`. */
  cancelRequest(): void { this.enqueue(() => this.carry(this.core.cancel_request(undefined, this.now()))); }
  /** Runs what is overdue now (call it when the page becomes visible: its timers may have been throttled). */
  checkNow(): void { this.enqueue(() => this.carry(this.core.tick(this.now()))); }
  /** The page resumed after a freeze, or the device woke: the machine measures its offsets again. */
  resumed(): void { this.enqueue(() => this.carry(this.core.resumed(this.now()))); }
  /** The stream's state changed (the stream's own listener calls it; tests without a stream call it directly). */
  streamChanged(live: boolean): void { this.enqueue(() => this.carry(this.core.stream(live, this.now()))); }
  /** For tests: the cell host. */
  get hostForTests(): NowPlayingHost | undefined { return this.host; }

  // The serial queue

  private now(): bigint { return big(this.clock.monoMs()); }
  private enqueue(job: () => void): void {
    if (this.ended) return;
    this.jobs.push(job);
    if (this.running) return;
    this.running = true;
    try {
      for (;;) {
        const next = this.jobs.shift();
        if (!next) break;
        try { next(); } catch (error) {
          // The queue makes one call at a time, so `nowPlaying:busy` or `reentered` would be this adapter's defect:
          // surface it rather than hide it. Any other failure of one input does not stop the next.
          const c = codeOf(error);
          if (c === 'nowPlaying:busy' || c === 'nowPlaying:reentered') queueMicrotask(() => { throw error; });
        }
      }
    } finally {
      this.running = false;
    }
  }

  /** Carries out one step's effects, in order, then arms the timer. Runs inside a job. */
  private carry(raw: glue.NowPlayingStep): void {
    const step = plain<StepValue>(raw);
    const K = glue.NowPlayingEffectKind;
    for (const effect of step.effects) {
      switch (effect.kind) {
        case K.Cell: this.submit(effect); break;
        case K.PausePlayer: this.emit({ type: 'pause', reason: (JSON.parse(effect.json) as { reason: never }).reason }); break;
        case K.ReadPosition: this.read(effect.read as bigint); break;
        case K.Resolved: {
          const { outcome } = JSON.parse(effect.json) as { outcome: NowPlayingRequestOutcome };
          const id = effect.request as bigint;
          const resolve = this.waiting.get(id);
          this.waiting.delete(id);
          resolve?.(outcome);
          break;
        }
        case K.PassFailed: { const e = JSON.parse(effect.json) as { to: never; reason: string }; this.emit({ type: 'passFailed', to: e.to, reason: e.reason }); break; }
        case K.OtherState: { const e = JSON.parse(effect.json) as { anchor?: never; from: never }; this.emit({ type: 'otherState', from: e.from, ...(e.anchor ? { anchor: e.anchor } : {}) }); break; }
        case K.AvailabilityChanged: { const e = JSON.parse(effect.json) as { availability: never }; this.emit({ type: 'availabilityChanged', availability: e.availability }); break; }
        case K.StateChanged: this.stateChanged(); break;
        case K.CloseCell: this.closeCell(); break;
      }
    }
    if (!this.ended) this.arm(step.nextDeadline);
  }
  /** A `Cell` effect: the command goes to the cell host after every earlier one; how it ended goes back to the machine. */
  private submit(effect: EffectValue): void {
    const id = effect.commandId as bigint;
    const host = this.host;
    const generation = this.generation;
    const result = (failure: string | undefined): void => {
      if (generation !== this.generation) return;
      this.enqueue(() => this.carry(this.core.command_result(id, failure, this.now())));
    };
    if (!host) { queueMicrotask(() => result('closed')); return; }
    let command: Record<string, unknown>;
    try { command = JSON.parse(effect.commandJson ?? '') as Record<string, unknown>; } catch { queueMicrotask(() => result('malformed')); return; }
    host.command(effect.command ?? String(command.command), command).then(() => result(undefined), (error: unknown) => result(codeOf(error) ?? describe(error)));
  }
  /** A `ReadPosition` effect: the player is read (it was just paused) and its answer, whenever it comes, goes back. */
  private read(read: bigint): void {
    const provider = this.provider;
    const answer = (job: () => glue.NowPlayingStep): void => { this.enqueue(() => this.carry(job())); };
    if (!provider) { queueMicrotask(() => answer(() => this.core.position_failed(read, this.now()))); return; }
    Promise.resolve().then(provider).then(
      value => {
        if (!value) { answer(() => this.core.position_nothing_loaded(read, this.now())); return; }
        let p: glue.NowPlayingPlayback;
        try { p = playbackValue(value); } catch { answer(() => this.core.position_failed(read, this.now())); return; }
        answer(() => this.core.position_read(read, p, this.now()));
      },
      () => answer(() => this.core.position_failed(read, this.now())));
  }
  private stateChanged(): void {
    const next = this.readState();
    this.current = next;
    for (const l of [...this.stateListeners]) { try { l(next); } catch { /* a listener's failure is its own */ } }
  }
  private closeCell(): void {
    this.ended = true;
    this.timer.clear(); this.due = undefined;
    // After `leave()`, `CloseCell` follows the `leave` command's result, which the cell host gives once the endpoint ran it: the release
    // is then being written, and the `bye` goes out when it is durable. The host closes after that write.
    const host = this.host;
    if (this.leaving && host?.closeWhenWritten) { this.generation++; this.host = undefined; void host.closeWhenWritten().catch(() => {}); } else this.dropHost();
    this.streamToken?.(); this.streamToken = undefined;
    for (const done of this.closedWaiters.splice(0)) done();
  }
  private dropHost(): void {
    this.generation++;
    const host = this.host; this.host = undefined;
    try { host?.close(); } catch { /* closed */ }
  }
  private arm(due: bigint | undefined): void {
    this.due = due === undefined ? undefined : Number(due);
    this.timer.at(this.due);
  }
  private readState(): NowPlayingState { return Object.freeze(JSON.parse(this.core.state_json()) as NowPlayingState); }
  private emit(event: NowPlayingEvent): void {
    if (this.eventListeners.size === 0) { if (this.undelivered.length < 64) this.undelivered.push(event); return; }
    for (const l of [...this.eventListeners]) { try { l(event); } catch { /* a listener's failure is its own */ } }
  }
}

function safeLive(stream: NowPlayingStream): boolean { try { return stream.live; } catch { return false; } }
