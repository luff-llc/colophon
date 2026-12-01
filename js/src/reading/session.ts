/**
 * The `reading.books/reading-now` cell for a web reading app (sessions §S13, docs/reading-now-cell.md): this device
 * is reading book B at place P; another device can open the book at exactly that place, and this one steps back.
 *
 * `ReadingNowSession` is an adapter over the core's machine, `ReadingNowCore`, built as `NowPlayingSession` is over
 * `NowPlayingCore` (docs/now-playing-core.md is the contract both follow). It decides nothing: it delivers every
 * input (the endpoint's view after every step, then that step's events, the cell host's failures and command
 * results, the stream's state, the app's calls and timer expiries) and carries out the machine's effects strictly in
 * order. Every call into the machine runs on one serial queue, one at a time, never inside another; what an effect
 * makes the app do (a listener that calls `update` from its `stepBack` handler) runs after the step being carried out.
 *
 * What stays here is platform work: the cell host and stream wiring, the timer armed from `next_deadline`, per-caller
 * cancellation (`AbortSignal`), events kept until a listener is added, and the page life cycle (`browser.ts`).
 */
import { glue, plain } from '../session/wasm.js';
import { codingError, decodeReadingNowAnchor, ReadingNowCodingError } from './anchor.js';
import type { HostAccount } from '../hosts/account.js';
import { SessionCellHost, type CellHostEvent, type CellHostOptions, type CellViewValue } from '../hosts/cell-host.js';
import type { ClaimStore } from '../hosts/claim-store.js';
import { Deadline, systemClock, type HostClock } from '../hosts/clock.js';
import type {
  ReadingNowEvent, ReadingNowHandoffPolicy, ReadingNowIntent, ReadingNowLeaveResult, ReadingNowOptions, ReadingNowPlace, ReadingNowPositionFields,
  ReadingNowRequestOutcome, ReadingNowState,
} from './types.js';

/** What the kit reads of the stream: whether it is live, and its status changes (`HomeStreamHost` provides this). */
export interface ReadingNowStream {
  readonly live: boolean;
  on(listener: (event: { type: string }) => void): () => void;
}

/** How `ReadingNowSession.open` reaches the account, the stream and the store. */
export interface ReadingNowOpenParams {
  /** The member's host account (`accountOf(session)`). */
  account: HostAccount;
  /** The home stream carrying the cell (`HomeStreamHost`, started). */
  stream: ReadingNowStream & CellHostOptions['carrier'];
  /**
   * Where the cell's claim is kept durably: in a browser, `privateClaimStore(new IndexedDBPrivateStore(...), ReadingNowSession.storeName)`.
   * Every tab of the app on this device must use the same one (the store's fence makes one tab supersede another).
   */
  store: ClaimStore;
  options: ReadingNowOptions;
  /** Default `systemClock` (`performance.now()` and `setTimeout`). */
  clock?: HostClock;
}

/** The machine as the adapter calls it (`glue.ReadingNowCore`; tests may give a fake). */
export type ReadingNowCoreLike = Pick<glue.ReadingNowCore,
  'opened' | 'open_failed' | 'cell_view' | 'cell_event' | 'cell_failed' | 'command_result' | 'stream' | 'update' | 'request_reading' | 'cancel_request'
  | 'flush' | 'position_written' | 'tick' | 'leave' | 'close' | 'set_handoff_policy' | 'state_json' | 'local_anchor' | 'can_retry' | 'writes_passive_position'>;
/** The cell host as the adapter uses it (`SessionCellHost`). */
export interface ReadingNowHost {
  command(name: string, command: Record<string, unknown>): Promise<void>;
  close(): void;
  /**
   * Closes after the write in progress completes, so what it held back (a leaving holder's `bye`) is sent first:
   * `written`, or `timedOut` (closed at its deadline, perhaps before the final write) or `ended` (the host had ended).
   */
  closeWhenWritten?(): Promise<'written' | 'timedOut' | 'ended'>;
  /** The longest a command may take before the host itself settles it (`SessionCellHost` gives its own bound). */
  readonly commandTimeoutMs?: number;
}

/** The most inputs that may wait behind the effect being carried out; one more closes the session (`overloaded`). */
export const MAX_QUEUED_INPUTS = 1_024;
/** How long a command is awaited when the host does not say (`commandTimeoutMs`). */
const DEFAULT_COMMAND_TIMEOUT_MS = 30_000;

/** `openWith`: any carrier, store and clock (tests, custom carriers). */
export interface ReadingNowOpenWithParams {
  member: string;
  options: ReadingNowOptions;
  /** The cell host's options (the adapter sets its namespace, cell name, clock, policy and join state). Thrown errors show as `couldNotJoin`. */
  make: () => Promise<CellHostOptions> | CellHostOptions;
  clock?: HostClock;
  /** The stream, when there is one; otherwise `streamLive` is its state, changed with `streamChanged`. */
  stream?: ReadingNowStream;
  streamLive?: boolean;
  /** Makes the machine (default `new glue.ReadingNowCore`). */
  core?: (member: string, policyJson: string, options: glue.ReadingNowOptions, restored: Uint8Array | undefined, recorded: Uint8Array | undefined, seed: Uint8Array) => ReadingNowCoreLike;
  /** Opens the cell host (default `SessionCellHost.open`). */
  openHost?: (options: CellHostOptions, listener: (event: CellHostEvent) => void) => Promise<ReadingNowHost>;
}

/** `ReadingNowEffect`, as plain values. */
interface EffectValue {
  kind: glue.ReadingNowEffectKind; json: string; commandId?: bigint; command?: string; commandJson?: string; member?: string; bytes: Uint8Array;
  request?: bigint; write?: bigint; positionJson?: string;
}
interface StepValue { effects: EffectValue[]; request?: bigint; nextDeadline?: bigint }
/** One input: a call into the machine (its step is carried out), and what to settle if it is dropped because the machine closed. */
interface Job { run: () => glue.ReadingNowStep | void; dropped?: () => void }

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
const handoff = (p: ReadingNowHandoffPolicy): glue.NowPlayingHandoffPolicy => p === 'never' ? glue.NowPlayingHandoffPolicy.Never : glue.NowPlayingHandoffPolicy.Automatic;
/** The place as the core's record. A number a u64 cannot hold is refused as the core would refuse it (`outOfRange`). */
function placeValue(p: ReadingNowPlace): glue.ReadingNowPlace {
  const u = (v: number): bigint => { if (!Number.isSafeInteger(v) || v < 0) throw new ReadingNowCodingError('outOfRange'); return BigInt(v); };
  return new glue.ReadingNowPlace(p.book, u(p.progress), p.page === undefined ? undefined : u(p.page), p.locator, p.reading);
}
const intentValue = (i: ReadingNowIntent | undefined): glue.ReadingNowIntent => i === 'here' ? glue.ReadingNowIntent.Here : glue.ReadingNowIntent.Continue;
const viewValue = (v: CellViewValue): glue.NowPlayingCellView => new glue.NowPlayingCellView(v.holder, v.isHolder, v.gated, v.entitled, v.canWrite);

export class ReadingNowSession {
  /** The cell's namespace and name. */
  static readonly namespace = 'reading.books';
  static readonly cellName = 'reading-now';
  /** The claim store's record name for this cell. */
  static readonly storeName = 'reading.books/reading-now';

  /** This device's member ID. */
  readonly member: string;
  private readonly core: ReadingNowCoreLike;
  private readonly clock: HostClock;
  private readonly make: () => Promise<CellHostOptions> | CellHostOptions;
  private readonly openHost: (options: CellHostOptions, listener: (event: CellHostEvent) => void) => Promise<ReadingNowHost>;
  private readonly policy: string | undefined;
  private policyChoice: ReadingNowHandoffPolicy;
  private host: ReadingNowHost | undefined;
  /** Bumped for every cell host opened or dropped: events and results from an older one are not delivered. */
  private generation = 0;
  private readonly timer: Deadline;
  private due: number | undefined;
  /** Inputs waiting for the pump, in order. */
  private readonly jobs: Job[] = [];
  /** The answers to effects just finished (a command's result, a reading): delivered before any queued input. */
  private readonly next: Job[] = [];
  private pumping = false;
  /** Ends the effect being awaited now (`close()` uses it), if any. */
  private interrupt: (() => void) | undefined;
  /** The caller of a request that got no ID, answered by the step's `RequestRefused`. */
  private refused: ((outcome: ReadingNowRequestOutcome) => void) | undefined;
  private ended = false;
  private overflowed = false;
  private current: ReadingNowState;
  private readonly stateListeners = new Set<(state: ReadingNowState) => void>();
  private readonly eventListeners = new Set<(event: ReadingNowEvent) => void>();
  private undelivered: ReadingNowEvent[] = [];
  /** Callers of `requestReading()` by the machine's request ID. */
  private readonly waiting = new Map<bigint, (outcome: ReadingNowRequestOutcome) => void>();
  private readonly closedWaiters: ((result: ReadingNowLeaveResult) => void)[] = [];
  private streamToken: (() => void) | undefined;
  /** `leave()` was called: the cell host closes after its last write instead of at once. */
  private leaving = false;

  // Opening

  /**
   * Opens the cell for `account` over `stream`, with its claim in `store`. It rejects only for a label, a kept anchor
   * or a cell policy the core refuses; any failure to join shows in `state.availability`, and reading here goes on.
   */
  static async open(params: ReadingNowOpenParams): Promise<ReadingNowSession> {
    const { account, stream, store, options } = params;
    return ReadingNowSession.openWith({
      member: account.member, options, stream, ...(params.clock ? { clock: params.clock } : {}),
      make: () => ({ account, carrier: stream, namespace: ReadingNowSession.namespace, cell: ReadingNowSession.cellName, store }),
    });
  }

  /** Opens the cell with any carrier, store and clock (`make`), for tests and custom carriers. */
  static async openWith(params: ReadingNowOpenWithParams): Promise<ReadingNowSession> {
    const s = new ReadingNowSession(params);
    if (params.stream) {
      const stream = params.stream;
      s.streamToken = stream.on(event => { if (event.type === 'status') s.streamChanged(safeLive(stream)); });
    }
    await s.join();
    return s;
  }

  private constructor(params: ReadingNowOpenWithParams) {
    const o = params.options;
    this.member = params.member;
    this.clock = params.clock ?? systemClock;
    this.make = params.make;
    this.openHost = params.openHost ?? ((options, listener) => SessionCellHost.open(options, listener));
    this.policy = o.cellPolicy;
    this.policyChoice = o.handoffPolicy ?? 'automatic';
    const live = params.stream ? safeLive(params.stream) : (params.streamLive ?? true);
    const options = new glue.ReadingNowOptions(o.label, handoff(this.policyChoice), live,
      optionalBig(o.requestTimeoutMs), optionalBig(o.publishIntervalMs), optionalBig(o.writeIntervalMs));
    const seed = crypto.getRandomValues(new Uint8Array(16));
    const makeCore = params.core ?? ((member, policy, opts, restored, recorded, idSeed) => new glue.ReadingNowCore(member, policy, opts, restored, recorded, idSeed));
    try {
      this.core = makeCore(this.member, this.policy ?? glue.session_default_policy(), options, o.restoredAnchor, o.recordedAnchor, seed);
    } catch (error) {
      throw codingError(error);
    } finally {
      seed.fill(0);
    }
    this.timer = new Deadline(this.clock, () => this.enqueue(() => this.core.tick(this.now())));
    this.current = this.readState();
  }

  /** What the app can show now (the machine's `state_json`). */
  get state(): ReadingNowState { return this.current; }
  /** Called after every change of `state`; returns the function that stops it. */
  subscribe(listener: (state: ReadingNowState) => void): () => void { this.stateListeners.add(listener); return () => { this.stateListeners.delete(listener); }; }
  /**
   * Called with every event, in order. `stepBack` is delivered before the role is handed over. Events that happen before
   * the first listener is added are kept and delivered to it, in order, when it is added.
   */
  on(listener: (event: ReadingNowEvent) => void): () => void {
    this.eventListeners.add(listener);
    const kept = this.undelivered;
    this.undelivered = [];
    for (const event of kept) { try { listener(event); } catch { /* a listener's failure is its own */ } }
    return () => { this.eventListeners.delete(listener); };
  }
  /** What this device does when another device asks (it may be changed at any time). */
  get handoffPolicy(): ReadingNowHandoffPolicy { return this.policyChoice; }
  set handoffPolicy(policy: ReadingNowHandoffPolicy) {
    this.policyChoice = policy;
    this.enqueue(() => { this.core.set_handoff_policy(handoff(policy)); });
  }
  /** This device's anchor as canonical bytes: keep it, and pass it back as `restoredAnchor` after a reload. */
  keptAnchor(): Uint8Array | undefined { return this.core.local_anchor() ?? undefined; }
  /** Whether this device writes passive `position` records for `book` now (the session asks for each write itself). */
  writesPassivePosition(book: string): boolean { return this.core.writes_passive_position(book); }

  /** Opens a cell host and delivers `opened` (or `open_failed`) to the machine. */
  private async join(): Promise<void> {
    const generation = ++this.generation;
    let o: CellHostOptions;
    try {
      o = { ...(await this.make()) };
    } catch (error) {
      this.enqueue(() => (this.core.open_failed(notGranted(error), describe(error), this.now())));
      return;
    }
    o.namespace = ReadingNowSession.namespace; o.cell = ReadingNowSession.cellName; o.clock = this.clock;
    o.reportSteps = true;
    if (this.policy !== undefined) o.policy = this.policy;
    o.state = () => this.core.local_anchor() ?? undefined;
    let joined = false;
    // Until the host is in hand (its commands are submitted to it), what it reports waits here, in order.
    let early: (() => glue.ReadingNowStep)[] | undefined = [];
    const deliver = (job: () => glue.ReadingNowStep): void => { if (early) early.push(job); else this.enqueue(job); };
    const listener = (event: CellHostEvent): void => {
      if (generation !== this.generation || this.ended) return;
      // Steps up to and including the open's own join are reflected in the view `opened` carries.
      if (event.type === 'joined') {
        joined = true;
        const view = event.view; const persisted = event.persisted; const state = event.state;
        deliver(() => (this.core.opened(viewValue(view), persisted, state, this.now())));
        return;
      }
      if (event.type === 'failed') { const reason = event.reason; deliver(() => (this.core.cell_failed(reason, this.now()))); return; }
      if (!joined) return;
      if (event.type === 'step') { const view = event.view; deliver(() => (this.core.cell_view(viewValue(view), this.now()))); }
      if (event.type === 'session') { const json = event.json; deliver(() => (this.core.cell_event(json, this.now()))); }
      // A hidden page's timers are throttled, its socket is not: every frame is a chance to run what is overdue.
      if ((event.type === 'sent' || event.type === 'session') && this.due !== undefined && this.clock.monoMs() >= this.due) {
        deliver(() => (this.core.tick(this.now())));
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
      this.enqueue(() => (this.core.open_failed(notGranted(error), describe(error), this.now())));
    }
  }

  /** Opens the cell again after it failed or could not be joined, when the machine allows it (`can_retry`). */
  async retry(): Promise<void> {
    if (this.ended || !this.core.can_retry()) return;
    this.dropHost();
    await this.join();
  }
  /**
   * Gives the role up and leaves: a holder steps back first and its place is written, every waiting request is
   * answered, the stopped place is published, and the cell is left. Resolves when the machine has closed the cell.
   */
  leave(): Promise<ReadingNowLeaveResult> {
    if (this.ended) return Promise.resolve({ kind: 'closed' });
    const done = new Promise<ReadingNowLeaveResult>(resolve => this.closedWaiters.push(resolve));
    this.leaving = true;
    this.enqueue(() => this.core.leave(this.now()), () => this.settleClosed({ kind: 'closed' }));
    return done;
  }
  /**
   * Stops at once, as a page that is unloaded would. A holder is told to step back; every waiting request answers. An
   * effect being awaited (a cell command) is not waited for: the cell host is closed first, so its command
   * ends as `closed`, and that result goes to the machine before its `close`.
   */
  close(): void {
    if (this.ended) return;
    const interrupt = this.interrupt;
    if (!interrupt) { this.enqueue(() => this.core.close(this.now())); return; }
    // The one input that does not wait for the effect being awaited: the page is ending. The awaited command ends as
    // `closed` with its host; the machine closes now (it is not in a call: the pump is suspended), and accepts nothing
    // after, so the interrupted command's result is not delivered.
    this.dropHost();
    interrupt();
    let step: glue.ReadingNowStep;
    try { step = this.core.close(this.now()); } catch { return; }
    void this.carry(plain<StepValue>(step), 0);
  }

  // What the app calls

  /**
   * Reports this device's place: a book opened or closed, a page turned, a jump, or a page mirrored from the holder.
   * The holder publishes it; any other device only keeps it. Throws `ReadingNowCodingError` for a value the core
   * refuses, when called outside an event listener; called from inside one it runs after the step being carried out,
   * and a refused value changes nothing.
   */
  update(place: ReadingNowPlace): void {
    const p = placeValue(place);
    let refused: unknown;
    this.enqueue(() => {
      try { return this.core.update(p, this.now()); } catch (error) { refused = codingError(error); return undefined; }
    });
    if (refused !== undefined) throw refused;
  }

  /**
   * The person navigated on this device. `intent` is `continue` unless the app says `here`: `continue` opens where
   * the account is; `here` keeps this device's reported place and offers the other as `otherState`. Resolves to
   * `read`, `readLocally`, `declined` or `cancelled`, as the machine decides. Aborting `signal` answers `cancelled`
   * for that caller alone; a signal that is already aborted answers at once without a request.
   */
  requestReading(options: { intent?: ReadingNowIntent; signal?: AbortSignal } = {}): Promise<ReadingNowRequestOutcome> {
    const signal = options.signal;
    const intent = intentValue(options.intent);
    if (signal?.aborted) return Promise.resolve({ kind: 'cancelled' });
    return new Promise<ReadingNowRequestOutcome>(resolve => {
      if (this.ended) { resolve({ kind: 'readLocally', reason: { kind: 'closed' } }); return; }
      this.enqueue(() => {
        const step = this.core.request_reading(intent, this.now());
        const id = step.request;
        // A request the machine refused to make (its counter is spent) has no ID: its `RequestRefused` effect answers it.
        if (id === undefined) { this.refused = resolve; return step; }
        const abort = (): void => { this.enqueue(() => this.core.cancel_request(id, this.now())); };
        this.waiting.set(id, outcome => { signal?.removeEventListener('abort', abort); resolve(outcome); });
        signal?.addEventListener('abort', abort, { once: true });
        return step;
      }, () => resolve({ kind: 'readLocally', reason: { kind: 'closed' } }));
    });
  }
  /** Every waiting caller gets `cancelled`. */
  cancelRequest(): void { this.enqueue(() => (this.core.cancel_request(undefined, this.now()))); }
  /** Runs what is overdue now (call it when the page becomes visible: its timers may have been throttled). */
  checkNow(): void { this.enqueue(() => (this.core.tick(this.now()))); }
  /**
   * How the write a `writePosition` event asked for ended. Call it for every one: only a write that was done makes its
   * place the written one. A failed write is asked for again (a new `writePosition`) after 30 s or at the next stop,
   * while this device is still at that place; a failed write of a place it has left is the app's to retry.
   */
  positionWritten(write: number, done: boolean): void { this.enqueue(() => (this.core.position_written(BigInt(write), done, this.now()))); }
  /** The app leaves the foreground or is about to be suspended: a place this device reached and has not written is written now. */
  flush(): void { this.enqueue(() => (this.core.flush(this.now()))); }
  /** The stream's state changed (the stream's own listener calls it; tests without a stream call it directly). */
  streamChanged(live: boolean): void { this.enqueue(() => (this.core.stream(live, this.now()))); }
  /** For tests: the cell host. */
  get hostForTests(): ReadingNowHost | undefined { return this.host; }

  // The serial effect pump

  private now(): bigint { return big(this.clock.monoMs()); }
  /** Queues one input. `dropped` settles what its caller awaits if the machine closes before the input runs. */
  private enqueue(run: Job['run'], dropped?: () => void): void {
    if (this.ended) { dropped?.(); return; }
    if (this.jobs.length >= MAX_QUEUED_INPUTS) {
      // Inputs pile up behind an effect that does not finish: fail closed, saying so, instead of growing or dropping.
      dropped?.();
      this.overloaded();
      return;
    }
    this.jobs.push(dropped ? { run, dropped } : { run });
    void this.pump();
  }
  /** The input queue overflowed: the app is told (`overloaded`), and the session closes as `close()` does. */
  private overloaded(): void {
    if (this.ended || this.overflowed) return;
    this.overflowed = true;
    this.emit({ type: 'overloaded', queued: this.jobs.length });
    if (this.interrupt) { this.close(); return; }
    // Not waiting on an effect (a burst of calls): the close goes first, past the cap.
    this.jobs.unshift({ run: () => this.core.close(this.now()) });
    void this.pump();
  }
  /**
   * Runs inputs one at a time and carries out each step's effects, finishing every effect before the next: a cell
   * command is awaited. No input reaches the machine while an effect is being awaited; the answer to the awaited
   * effect (`command_result`) is the next input, ahead of everything queued meanwhile. The first input runs
   * synchronously when the pump is idle, so a refusal can be thrown to the caller and a `stepBack` is delivered inside
   * the call that caused it.
   */
  private async pump(): Promise<void> {
    if (this.pumping) return;
    this.pumping = true;
    try {
      while (!this.ended) {
        const job = this.next.shift() ?? this.jobs.shift();
        if (!job) break;
        let step: glue.ReadingNowStep | void;
        try { step = job.run(); } catch (error) {
          // One call at a time, so `readingNow:busy` or `reentered` would be this adapter's defect: surface it. Any
          // other failure of one input does not stop the next.
          const c = codeOf(error);
          if (c === 'readingNow:busy' || c === 'readingNow:reentered') queueMicrotask(() => { throw error; });
          continue;
        }
        const pending = step ? this.carry(plain<StepValue>(step), 0) : undefined;
        if (pending) await pending;
        // A request without an ID whose step carried no `RequestRefused` is the machine's defect: the caller is not left waiting.
        if (this.refused) { const r = this.refused; this.refused = undefined; r({ kind: 'cancelled' }); }
      }
    } finally {
      this.pumping = false;
      if (this.ended) this.dropQueued();
    }
  }
  /** The machine closed: nothing queued will run; what its callers await is settled. */
  private dropQueued(): void {
    const dropped = [...this.next.splice(0), ...this.jobs.splice(0)];
    for (const job of dropped) { try { job.dropped?.(); } catch { /* the caller's own */ } }
  }

  /**
   * Carries out one step's effects from `from`, in order, each finished before the next, then arms the timer. It is
   * synchronous until an effect must be awaited (a cell command); then it returns the promise of the rest.
   */
  private carry(step: StepValue, from: number): Promise<void> | undefined {
    const K = glue.ReadingNowEffectKind;
    // Every effect of the step is carried out, those after `CloseCell` included (the machine reports its final state
    // after closing); a command after it ends as `closed`.
    for (let i = from; i < step.effects.length; i++) {
      const effect = step.effects[i] as EffectValue;
      switch (effect.kind) {
        case K.Cell: return this.submit(effect).then(() => this.carry(step, i + 1));
        case K.StepBack: this.emit({ type: 'stepBack', reason: (JSON.parse(effect.json) as { reason: never }).reason }); break;
        case K.WritePosition: {
          // The place and the fields of its `position` operation are the core's; a value it cannot read is not written.
          try {
            const fields = JSON.parse(effect.positionJson ?? '') as ReadingNowPositionFields;
            this.emit({ type: 'writePosition', write: Number(effect.write ?? 0n), anchor: decodeReadingNowAnchor(effect.bytes), fields: Object.freeze(fields) });
          } catch { /* not a place */ }
          break;
        }
        case K.Resolved: {
          const { outcome } = JSON.parse(effect.json) as { outcome: ReadingNowRequestOutcome };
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
        case K.RequestRefused: {
          const { outcome } = JSON.parse(effect.json) as { outcome: ReadingNowRequestOutcome };
          const r = this.refused; this.refused = undefined;
          r?.(outcome);
          break;
        }
        default: break;
      }
    }
    if (!this.ended) this.arm(step.nextDeadline);
    return undefined;
  }
  /**
   * A `Cell` effect: the command goes to the cell host and is awaited; how it ended is the machine's next input. A
   * command of an older or closed host ends as `closed`.
   */
  private async submit(effect: EffectValue): Promise<void> {
    const id = effect.commandId as bigint;
    const host = this.host;
    const generation = this.generation;
    let failure: string | undefined;
    if (!host) failure = 'closed';
    else {
      let command: Record<string, unknown> | undefined;
      try { command = JSON.parse(effect.commandJson ?? '') as Record<string, unknown>; } catch { failure = 'malformed'; }
      if (command) {
        const running = host.command(effect.command ?? String(command.command), command);
        const limit = host.commandTimeoutMs ?? DEFAULT_COMMAND_TIMEOUT_MS;
        let timedOut = false;
        failure = await new Promise<string | undefined>(resolve => {
          const stop = this.clock.setTimer(() => { timedOut = true; resolve('timeout'); }, limit);
          this.interrupt = () => { stop(); resolve('closed'); };
          running.then(() => { stop(); resolve(undefined); }, (error: unknown) => { stop(); resolve(codeOf(error) ?? describe(error)); });
        });
        this.interrupt = undefined;
        if (timedOut && generation === this.generation) {
          // A command the host never settled: the host is closed, so it cannot run it late; the machine is told the
          // command failed, then that the cell failed.
          this.dropHost();
          this.next.push({ run: () => this.core.command_result(id, 'timeout', this.now()) });
          this.next.push({ run: () => this.core.cell_failed('commandTimeout', this.now()) });
          return;
        }
        if (generation !== this.generation && failure === undefined) failure = 'closed';
      }
    }
    this.next.push({ run: () => this.core.command_result(id, failure, this.now()) });
  }
  private stateChanged(): void {
    const next = this.readState();
    this.current = next;
    for (const l of [...this.stateListeners]) { try { l(next); } catch { /* a listener's failure is its own */ } }
  }
  private closeCell(): void {
    this.ended = true;
    this.timer.clear(); this.due = undefined;
    this.dropQueued();
    this.streamToken?.(); this.streamToken = undefined;
    // After `leave()`, `CloseCell` follows the `leave` command's result, which the cell host gives once the endpoint
    // ran it: the release is then being written, and the `bye` goes out when it is durable. The host closes after
    // that write, or at its deadline (then the release may not have been sent: `leave()` says so).
    const host = this.host;
    if (this.leaving && host?.closeWhenWritten) {
      this.generation++; this.host = undefined;
      void host.closeWhenWritten().then(
        r => this.settleClosed(r === 'written' ? { kind: 'released' } : { kind: 'closedBeforeWritten', reason: r }),
        () => this.settleClosed({ kind: 'closedBeforeWritten', reason: 'ended' }));
    } else {
      this.dropHost();
      this.settleClosed(this.leaving ? { kind: 'released' } : { kind: 'closed' });
    }
  }
  private settleClosed(result: ReadingNowLeaveResult): void { for (const done of this.closedWaiters.splice(0)) done(result); }
  private dropHost(): void {
    this.generation++;
    const host = this.host; this.host = undefined;
    try { host?.close(); } catch { /* closed */ }
  }
  private arm(due: bigint | undefined): void {
    this.due = due === undefined ? undefined : Number(due);
    this.timer.at(this.due);
  }
  private readState(): ReadingNowState { return Object.freeze(JSON.parse(this.core.state_json()) as ReadingNowState); }
  private emit(event: ReadingNowEvent): void {
    if (this.eventListeners.size === 0) { if (this.undelivered.length < 64) this.undelivered.push(event); return; }
    for (const l of [...this.eventListeners]) { try { l(event); } catch { /* a listener's failure is its own */ } }
  }
}

function safeLive(stream: ReadingNowStream): boolean { try { return stream.live; } catch { return false; } }
