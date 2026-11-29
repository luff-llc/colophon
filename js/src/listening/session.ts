/**
 * The `listening.podcasts/now-playing` cell for a web player (sessions §S12, docs/now-playing.md §10): this device is
 * playing episode E at position P; another device can continue from exactly there, and this one pauses.
 *
 * It is a thin layer over a `CellSession`: it decides nothing the core decides (who holds, when a take is allowed, when
 * a restarted holder retakes), and adds only what §S12 leaves to the application: the anchor, its translation to this
 * device's clock, when to publish, what the holder does with an ask, and one pause event per loss of the role.
 *
 * Cell events reach it through one ordered queue, handled a microtask later (after the cell's own state has moved);
 * commands go to the cell host in the order the app's calls make them. Local playback is never blocked: when the
 * stream, the cell or the account does not allow handoff, `requestPlayback()` answers `playLocally` at once and
 * `update` keeps working. Nothing here throws for an expected condition; failures show in `state.availability`.
 */
import { clampClock, defaultMaximumProjectionMs, LOCAL_CLOCK, NowPlayingAnchor, NowPlayingPresence, type NowPlayingClockOffset } from './anchor.js';
import type { HostAccount } from '../hosts/account.js';
import type { CellEvent, CellState } from '../hosts/cell.js';
import type { CellHostOptions } from '../hosts/cell-host.js';
import type { ClaimStore, StoredClaim } from '../hosts/claim-store.js';
import { systemClock, type HostClock } from '../hosts/clock.js';
import type {
  NowPlayingAvailability, NowPlayingEvent, NowPlayingHandoffPolicy, NowPlayingMember, NowPlayingOptions, NowPlayingPauseReason, NowPlayingPlayback,
  NowPlayingPositionProvider, NowPlayingPositionSource, NowPlayingRequestOutcome, NowPlayingStart, NowPlayingState, NowPlayingUnavailable,
} from './types.js';

/** The cell as this kit uses it: `CellSession` provides exactly this. */
export interface NowPlayingCell {
  readonly state: CellState;
  readonly host: { on(listener: (event: { type: string; reason?: unknown }) => void): () => void };
  events(listener: (event: CellEvent) => void): () => void;
  subscribe(listener: (state: CellState) => void): () => void;
  take(state?: Uint8Array): Promise<void>;
  ask(): Promise<void>;
  pass(to: string, snapshot: Uint8Array): Promise<void>;
  decline(to: string): Promise<void>;
  publish(payload: Uint8Array): Promise<unknown>;
  presence(payload: Uint8Array): Promise<void>;
  ping(to: string): Promise<void>;
  leave(): Promise<void>;
  close(): void;
}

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

/** `openWith`: any carrier, store and clock (tests, custom carriers). */
export interface NowPlayingOpenWithParams {
  member: string;
  options: NowPlayingOptions;
  /** The cell host's options (the kit sets its namespace, cell name, clock, policy and state). Thrown errors show as `couldNotJoin`. */
  make: () => Promise<CellHostOptions> | CellHostOptions;
  clock?: HostClock;
  /** The stream, when there is one; otherwise `streamLive` is the stream's state, changed with `streamChanged`. */
  stream?: NowPlayingStream;
  streamLive?: boolean;
  /** Joins the cell (default `CellSession.join`). */
  join?: (options: CellHostOptions) => Promise<NowPlayingCell>;
}

type Input =
  | { kind: 'cell'; event: CellEvent }
  | { kind: 'failed'; reason: string }
  | { kind: 'cellState' }
  | { kind: 'stream'; live: boolean }
  | { kind: 'tick' }
  | { kind: 'requestDeadline' }
  | { kind: 'commandFailed'; name: string; reason: string };

type Reading = { kind: 'player'; playback: NowPlayingPlayback } | { kind: 'fallback'; why: 'noProvider' | 'timedOut' | 'nothingLoaded' | 'invalidReading' };

const AVAILABLE: NowPlayingAvailability = Object.freeze({ kind: 'available' });
const unavailable = (reason: NowPlayingUnavailable): NowPlayingAvailability => Object.freeze({ kind: 'unavailable', reason });
const describe = (error: unknown): string => error instanceof Error ? `${error.name}: ${error.message}` : String(error);
const codeOf = (error: unknown): string | undefined => {
  const c = (error as { code?: unknown } | null)?.code;
  return typeof c === 'string' ? c : undefined;
};
/** The core's refusal of a member without a `records` entry for the namespace (`denied:notGranted`). */
const notGranted = (error: unknown): boolean => {
  const e = error as { code?: unknown; kind?: unknown; reason?: unknown } | null;
  return codeOf(error) === 'denied:notGranted' || (e?.kind === 'Denied' && e.reason === 'notGranted');
};
const FAR_PAST = -Number.MAX_SAFE_INTEGER;

export class NowPlayingSession {
  /** The cell's namespace and name. */
  static readonly namespace = 'listening.podcasts';
  static readonly cellName = 'now-playing';
  /** The claim store's record name for this cell. */
  static readonly storeName = 'listening.podcasts/now-playing';

  /** This device's member ID. */
  readonly member: string;
  /** Reads the player at the moments that matter; undefined falls back to the last `update`. */
  positionProvider: NowPlayingPositionProvider | undefined;
  /** What this device does when another device asks (it may be changed at any time). */
  handoffPolicy: NowPlayingHandoffPolicy;

  private current: NowPlayingState;
  private readonly stateListeners = new Set<(state: NowPlayingState) => void>();
  private readonly eventListeners = new Set<(event: NowPlayingEvent) => void>();
  private undelivered: NowPlayingEvent[] = [];
  private readonly options: NowPlayingOptions;
  private readonly clock: HostClock;
  private readonly make: () => Promise<CellHostOptions> | CellHostOptions;
  private readonly joinCell: (options: CellHostOptions) => Promise<NowPlayingCell>;
  private local: NowPlayingAnchor | undefined;
  private readonly inputs: Input[] = [];
  private draining = false;
  private cell: NowPlayingCell | undefined;
  private tokens: (() => void)[] = [];
  private streamToken: (() => void) | undefined;
  private timer: (() => void) | undefined;
  /** When the housekeeping timer is due (monotonic ms). */
  private due = Number.POSITIVE_INFINITY;
  private joining = false;
  private closed = false;
  /** `leave()` has begun: no request starts any more. */
  private leaving = false;
  /** This device holds the role, as the app has been told (false from the moment a pass begins). */
  private holdsRole = false;
  private passingTo: string | undefined;
  /** Requests made while a pass was in flight, waiting for it to settle (true: cancelled meanwhile). */
  private readonly passWaiters = new Set<(cancelled: boolean) => void>();
  private streamLive: boolean;
  private failure: NowPlayingUnavailable | undefined;
  /** Callers of `requestPlayback()` waiting for the holder. Each is resolved only by taking it out of this map. */
  private readonly waiting = new Map<number, (outcome: NowPlayingRequestOutcome) => void>();
  private nextWaiter = 0;
  private requestDeadline: (() => void) | undefined;
  /** The last request answered `playLocally` while its ask was still pending in the core. */
  private playingLocally = false;
  /** The state supplied with this device's pending take (a re-stamped anchor on this device's clock). */
  private takeState: Uint8Array | undefined;
  /** The member whose clock `state.lastAnchor` is on. */
  private lastAnchorClock: string | undefined;
  /** The last other member seen holding. */
  private followed: string | undefined;
  private readonly offsets = new Map<string, { offset: number; error: number; since: number }>();
  private readonly labels = new Map<string, string | undefined>();
  private readonly lastPing = new Map<string, number>();
  private lastPublished = FAR_PAST;
  private lastPresence = FAR_PAST;
  private holderTimeoutMs = 15_000;
  private askTimeoutMs = 1_500;
  private presenceTimeoutMs = 15_000;
  /** For tests: asks are heard but not answered (a holder that is reachable but whose app does not answer). */
  ignoresAsksForTests = false;

  // Opening

  /**
   * Opens the cell for `account` over `stream`, with its claim in `store`. It never rejects: if the cell cannot be
   * joined the session reports why (`state.availability`) and local playback goes on; `retry()` tries again.
   */
  static async open(params: NowPlayingOpenParams): Promise<NowPlayingSession> {
    const { account, stream, store, options } = params;
    let member = '';
    try { member = account.member; } catch { /* reported by the join */ }
    return NowPlayingSession.openWith({
      member, options, stream, ...(params.clock ? { clock: params.clock } : {}),
      make: () => ({ account, carrier: stream, namespace: NowPlayingSession.namespace, cell: NowPlayingSession.cellName, store }),
    });
  }

  /** Opens the cell with any carrier, store and clock (`make`), for tests and custom carriers. Never rejects. */
  static async openWith(params: NowPlayingOpenWithParams): Promise<NowPlayingSession> {
    const join = params.join ?? (async (o: CellHostOptions): Promise<NowPlayingCell> => {
      // Loaded on first use, so that the anchor and the session can be used and tested without the wasm module.
      const { CellSession } = await import('../hosts/cell.js');
      return CellSession.join(o);
    });
    const live = params.stream ? safeLive(params.stream) : (params.streamLive ?? true);
    const s = new NowPlayingSession(params.member, params.clock ?? systemClock, live, params.options, params.make, join);
    if (params.stream) {
      const stream = params.stream;
      s.streamToken = stream.on(event => { if (event.type === 'status') s.push({ kind: 'stream', live: safeLive(stream) }); });
      // A status that changed between reading `live` and listening is read again.
      s.push({ kind: 'stream', live: safeLive(stream) });
    }
    await s.join();
    return s;
  }

  private constructor(member: string, clock: HostClock, streamLive: boolean, options: NowPlayingOptions,
    make: () => Promise<CellHostOptions> | CellHostOptions, join: (options: CellHostOptions) => Promise<NowPlayingCell>) {
    this.member = member; this.clock = clock; this.options = { ...options }; this.make = make; this.joinCell = join;
    this.streamLive = streamLive;
    this.handoffPolicy = options.handoffPolicy ?? 'automatic';
    this.positionProvider = options.positionProvider;
    this.local = options.restoredAnchor;
    this.current = Object.freeze({
      availability: unavailable({ kind: 'starting' }), isHolder: false, gated: false, holderLapsed: false, requesting: false, writesPassiveProgress: true,
      ...(options.restoredAnchor ? { localAnchor: options.restoredAnchor } : {}),
    });
  }

  /** What the app can show now. */
  get state(): NowPlayingState { return this.current; }
  /** Called after every change of `state`; returns the function that stops it. */
  subscribe(listener: (state: NowPlayingState) => void): () => void { this.stateListeners.add(listener); return () => { this.stateListeners.delete(listener); }; }
  /**
   * Called with every event, in order. `pause` is delivered before the role is handed over. Events that happen before
   * the first listener is added (while the session opens, for example a restarted holder that yields at once) are kept
   * and delivered to it, in order, when it is added. Returns the function that stops it.
   */
  on(listener: (event: NowPlayingEvent) => void): () => void {
    this.eventListeners.add(listener);
    const kept = this.undelivered;
    this.undelivered = [];
    for (const event of kept) { try { listener(event); } catch { /* a listener's failure is its own */ } }
    return () => { this.eventListeners.delete(listener); };
  }

  private get maximumProjectionMs(): number { return this.options.maximumProjectionMs ?? defaultMaximumProjectionMs(this.holderTimeoutMs); }

  private async join(): Promise<void> {
    if (this.closed || this.joining || this.cell) return;
    this.joining = true;
    try {
      const o: CellHostOptions = { ...(await this.make()) };
      o.namespace = NowPlayingSession.namespace; o.cell = NowPlayingSession.cellName; o.clock = this.clock;
      if (this.options.cellPolicy !== undefined) o.policy = this.options.cellPolicy;
      o.state = () => this.local?.encode();
      this.readPolicy(o.policy);
      // A device restarting as the holder of its stored claim holds the role from the start (§S6): if it yields before
      // this session hears of it, it is still told to pause.
      let stored: StoredClaim | undefined;
      try { stored = await o.store.load(); } catch { stored = undefined; }
      const restoredHolder = storedHolder(stored) === this.member;
      const joined = await this.joinCell(o);
      if (this.closed) { joined.close(); return; }
      this.tokens = [
        joined.events(event => this.push({ kind: 'cell', event })),
        joined.host.on(event => {
          if (event.type === 'failed') this.push({ kind: 'failed', reason: String(event.reason ?? 'failed') });
          // Every frame the host sends or receives is a chance to run overdue housekeeping: a background tab's timers
          // are throttled, its socket's messages are not.
          else if (event.type === 'sent' || event.type === 'session') this.overdue();
        }),
        joined.subscribe(() => this.push({ kind: 'cellState' })),
      ];
      this.cell = joined;
      this.failure = undefined;
      // Baseline after listening: a restarted holder holds (gated) without an event.
      const now = joined.state;
      this.holdsRole = restoredHolder || now.isHolder;
      if (this.holdsRole && !now.isHolder) this.loseRole({ kind: 'displaced', ...(now.holder !== undefined ? { by: this.memberValue(now.holder) } : {}) });
      const anchor = NowPlayingAnchor.tryDecode(now.state);
      if (anchor) { this.setLast(anchor, now.claim?.holder); }
      if (now.holder !== undefined && now.holder !== this.member) { this.followed = now.holder; this.ping(now.holder); }
      this.sendPresence();
      this.arm();
    } catch (error) {
      // A member with no `records` entry for the namespace cannot join the cell at all.
      this.failure = notGranted(error) ? { kind: 'notEntitled' } : { kind: 'couldNotJoin', detail: describe(error) };
    } finally {
      this.joining = false;
    }
    this.refresh();
  }
  private readPolicy(json: string | undefined): void {
    if (json === undefined) return;
    let p: Record<string, unknown>;
    try { p = JSON.parse(json) as Record<string, unknown>; } catch { return; }
    const read = (k: string): number | undefined => { const v = p[k]; return typeof v === 'number' && Number.isSafeInteger(v) && v > 0 ? v : undefined; };
    this.holderTimeoutMs = read('holderTimeoutMs') ?? this.holderTimeoutMs;
    this.presenceTimeoutMs = read('presenceTimeoutMs') ?? this.presenceTimeoutMs;
    this.askTimeoutMs = read('askTimeoutMs') ?? this.askTimeoutMs;
  }

  /** Opens the cell again after it failed or could not be joined (from the last stored claim: the restart rules apply). */
  async retry(): Promise<void> {
    if (this.closed || (this.cell && !this.failure)) return;
    this.dropCell();
    this.failure = undefined;
    await this.join();
  }
  /**
   * Gives the role up (a holder releases it, so nobody holds) and leaves the session. A holder is told to pause first,
   * and every waiting request answers, before anything is sent; then the player is read and the stopped position is
   * published before the release.
   */
  async leave(): Promise<void> {
    const cell = this.cell;
    if (!cell || this.closed) { this.close(); return; }
    this.leaving = true;
    const wasHolder = this.holdsRole; const pausedAt = this.clock.monoMs(); const lastUpdate = this.local ?? this.current.lastAnchor;
    this.end();
    if (wasHolder) {
      const final = await this.stoppedAnchor(pausedAt, lastUpdate);
      if (final && !this.closed) this.publish(final);
    }
    try { await cell.leave(); } catch { /* the cell ended anyway */ }
    this.close();
  }
  /**
   * Stops at once, as a page that is unloaded would: the stored claim is what the next start begins from. A holder is
   * told to pause (`pause` `ended`) and every waiting request answers `playLocally` (`closed`) before the cell goes.
   * Every timer is cleared.
   */
  close(): void {
    if (this.closed) return;
    this.end();
    this.closed = true;
    this.dropCell();
    this.streamToken?.(); this.streamToken = undefined;
    this.inputs.length = 0;
    this.refresh();
  }
  /** What closing and leaving share, run synchronously and once. */
  private end(): void {
    this.clearPass();
    this.loseRole({ kind: 'ended' });
    this.resolve(this.playLocally({ kind: 'closed' }));
  }
  private dropCell(): void {
    this.clearTimer();
    for (const t of this.tokens) t();
    this.tokens = [];
    try { this.cell?.close(); } catch { /* closed */ }
    this.cell = undefined;
  }

  // What the app calls

  /**
   * Reports this device's playback: on play, pause, seek, rate change and episode change (and after a stall, so the
   * anchor stays true). The holder publishes it; any other device only keeps it. Stamped with this device's clock.
   * Throws `NowPlayingCodingError` for a value outside the anchor's format (an empty ID, a negative position).
   */
  update(playback: NowPlayingPlayback): void {
    const anchor = new NowPlayingAnchor({ episode: playback.episode, show: playback.show, positionMs: playback.positionMs,
      ratePermille: playback.ratePermille ?? 1_000, playing: playback.playing, at: clampClock(this.clock.monoMs()) });
    const wasPlaying = this.local?.playing;
    this.setLocal(anchor);
    if (this.holdsRole && this.passingTo === undefined) this.publish(anchor);
    if (wasPlaying !== playback.playing) this.sendPresence();
    this.refresh();
  }

  /**
   * The user pressed Play on this device. If this device holds the role, or handoff is unavailable, it answers at once.
   * Otherwise it asks the holder (§S5); the holder passes (`play`, from the holder's stopped position, exact), declines,
   * or has lapsed (then this device takes, from the last anchor it knew, projected). A holder that is live and
   * answering is never displaced. `signal` cancels this caller's wait (it gets `cancelled`); after `requestTimeoutMs`
   * every waiting caller gets `playLocally` (`noAnswer`).
   */
  async requestPlayback(options: { signal?: AbortSignal } = {}): Promise<NowPlayingRequestOutcome> {
    const signal = options.signal;
    if (signal?.aborted) return { kind: 'cancelled' };
    const reason = this.unavailableReason();
    if (reason) return this.playLocally(reason);
    const cell = this.cell;
    if (!cell) return this.playLocally({ kind: 'starting' });
    // A pass in flight: this device is no longer the player but its core may still hold. Wait for the pass to settle,
    // then this is an ordinary request (never an ask to itself).
    if (this.passingTo !== undefined) {
      if (await this.passSettled(signal)) return { kind: 'cancelled' };
      return this.requestPlayback(options);
    }
    if (this.holdsRole) {
      const start = this.best({ kind: 'held' });
      this.startPlaying(start);
      this.refresh();
      return start ? { kind: 'play', start } : { kind: 'play' };
    }
    if (this.waiting.size > 0) return this.wait(signal);
    // The state a take starts from: the last anchor known, re-stamped on this clock (§S12 "Whose clock").
    const s = this.best({ kind: 'local' });
    let restamped: NowPlayingAnchor | undefined;
    if (s) { try { restamped = s.anchor.with({ positionMs: s.positionMs, at: clampClock(this.clock.monoMs()) }); } catch { restamped = s.anchor; } }
    this.takeState = restamped?.encode();
    const waited = this.wait(signal);
    if (cell.state.holder === undefined) {
      this.send('take', () => cell.take(this.takeState));
    } else {
      // `ask` first: it records the ask; `take` then only gives the want its state (a take that §S5 does not allow yet
      // waits, and a pass that arrives wins).
      this.send('ask', () => cell.ask());
      const state = this.takeState;
      this.send('take', () => cell.take(state));
    }
    this.armRequestDeadline();
    this.refresh();
    return waited;
  }
  /**
   * Stops waiting for the holder: every waiting caller gets `cancelled`. The ask cannot be withdrawn: if the holder
   * passes anyway, this device becomes holder paused at the passed position (it publishes it, so no position is lost).
   */
  cancelRequest(): void {
    for (const w of [...this.passWaiters]) w(true);
    this.resolve({ kind: 'cancelled' });
    this.refresh();
  }

  /**
   * Runs the housekeeping that is due now (presence, the playing holder's republish, the offset measurement) instead of
   * waiting for its timer. Call it when the page becomes visible again: a hidden page's timers may have been throttled.
   */
  checkNow(): void { if (!this.closed) this.push({ kind: 'tick' }); }
  /**
   * The page resumes after it was frozen, or the device woke from sleep: this device's monotonic clock may have
   * stopped meanwhile, so the offsets it measured are dropped (until measured again a start is not projected) and
   * measured again at once, and the housekeeping that is due runs now. The stream host reconnects on its own
   * (`HomeStreamHost.retryNow()` makes it try at once); if another device took the role meanwhile, this device yields
   * and is told to pause.
   */
  resumed(): void {
    if (this.closed) return;
    this.offsets.clear();
    this.lastPing.clear();
    this.push({ kind: 'tick' });
  }
  /** For tests without a stream: the stream's state changed. */
  streamChanged(live: boolean): void { this.push({ kind: 'stream', live }); }
  /** For tests: the offset measured to `peer`. */
  offsetForTests(peer: string): { offset: number; error: number } | undefined { const o = this.offsets.get(peer); return o && { offset: o.offset, error: o.error }; }
  /** For tests: the cell. */
  get cellForTests(): NowPlayingCell | undefined { return this.cell; }
  /** For tests: a pass made by hand (with `ignoresAsksForTests`). */
  passForTests(to: string): boolean { return this.passTo(to); }

  /** Resolves when the pass in flight has settled; true when the caller cancelled meanwhile. */
  private passSettled(signal: AbortSignal | undefined): Promise<boolean> {
    return new Promise<boolean>(resolve => {
      const abort = (): void => done(true);
      const done = (cancelled: boolean): void => {
        if (!this.passWaiters.delete(done)) return;
        signal?.removeEventListener('abort', abort);
        this.setState({ requesting: this.waiting.size > 0 || this.passWaiters.size > 0 });
        resolve(cancelled);
      };
      this.passWaiters.add(done);
      this.setState({ requesting: true });
      this.refresh();
      signal?.addEventListener('abort', abort, { once: true });
      if (signal?.aborted) abort();
    });
  }
  /** The pass in flight ended (sent and yielded, refused, abandoned, or the cell ended): waiting requests go on. */
  private clearPass(): void {
    if (this.passingTo === undefined) return;
    this.passingTo = undefined;
    // After the input that settled it has been handled, so they see the state it left.
    if (this.passWaiters.size > 0) queueMicrotask(() => { for (const w of [...this.passWaiters]) w(false); });
  }
  private wait(signal: AbortSignal | undefined): Promise<NowPlayingRequestOutcome> {
    const id = this.nextWaiter++;
    return new Promise<NowPlayingRequestOutcome>(resolve => {
      const abort = (): void => this.finish(id, { kind: 'cancelled' });
      this.waiting.set(id, outcome => { signal?.removeEventListener('abort', abort); resolve(outcome); });
      this.setState({ requesting: true });
      signal?.addEventListener('abort', abort, { once: true });
      if (signal?.aborted) abort();
    });
  }
  /** Resolves one waiting caller, if it is still waiting. */
  private finish(id: number, outcome: NowPlayingRequestOutcome): void {
    const resolve = this.waiting.get(id);
    if (!resolve) return;
    this.waiting.delete(id);
    if (this.waiting.size === 0) { this.requestDeadline?.(); this.requestDeadline = undefined; this.setState({ requesting: false }); }
    resolve(outcome);
    this.refresh();
  }
  private get requestTimeoutMs(): number { return Math.max(1, this.options.requestTimeoutMs ?? (this.holderTimeoutMs + 2 * this.askTimeoutMs)); }
  private armRequestDeadline(): void {
    this.requestDeadline?.();
    this.requestDeadline = this.clock.setTimer(() => this.push({ kind: 'requestDeadline' }), this.requestTimeoutMs);
  }

  // Inputs, in order

  private push(input: Input): void {
    if (this.closed) return;
    this.inputs.push(input);
    if (this.draining) return;
    this.draining = true;
    queueMicrotask(() => {
      try {
        for (;;) {
          const next = this.inputs.shift();
          if (!next) break;
          try { this.handle(next); } catch { /* one input's failure does not stop the next */ }
        }
      } finally {
        this.draining = false;
      }
    });
  }

  private handle(input: Input): void {
    if (this.closed) return;
    switch (input.kind) {
      case 'cell': this.cellEvent(input.event); break;
      case 'failed': {
        this.failure = { kind: 'cellFailed', reason: input.reason };
        this.clearPass();
        this.loseRole(input.reason === 'superseded' ? { kind: 'superseded' } : { kind: 'failed', reason: input.reason });
        this.resolve(this.playLocally({ kind: 'cellFailed', reason: input.reason }));
        this.clearTimer();
        break;
      }
      case 'cellState': break;
      case 'stream':
        this.streamLive = input.live;
        if (!input.live && this.waiting.size > 0) this.resolve(this.playLocally({ kind: 'streamDown' }));
        if (input.live) this.sendPresence();
        break;
      case 'tick': this.tick(); break;
      case 'requestDeadline':
        if (this.waiting.size > 0) this.resolve(this.playLocally({ kind: 'noAnswer' }));
        break;
      case 'commandFailed':
        if (input.name === 'pass' && this.passingTo !== undefined) this.passRefused(this.passingTo, input.reason);
        if ((input.name === 'ask' || input.name === 'take') && this.waiting.size > 0) this.resolve(this.playLocally({ kind: 'cellFailed', reason: input.reason }));
        break;
    }
    this.refresh();
  }

  private cellEvent(event: CellEvent): void {
    switch (event.event) {
      case 'becameHolder': {
        this.setState({ holderLapsed: false });
        const anchor = NowPlayingAnchor.tryDecode(event.snapshot);
        let publisher: string | undefined;
        if (event.via === 'pass') publisher = event.claim.via;
        else if (this.takeState && sameBytes(this.takeState, event.snapshot)) publisher = this.member;
        else publisher = this.lastAnchorClock;
        if (anchor) this.setLast(anchor, publisher);
        this.holdsRole = true;
        this.clearPass();
        this.takeState = undefined;
        if (this.waiting.size > 0) {
          this.playingLocally = false;
          const source: NowPlayingStart['source'] = event.via === 'pass' ? { kind: 'passed', from: event.claim.via ?? '' } : { kind: 'taken', ...(this.followed !== undefined ? { from: this.followed } : {}) };
          const start = anchor ? this.makeStart(anchor, publisher, source) : undefined;
          this.startPlaying(start);
          this.resolve(start ? { kind: 'play', start } : { kind: 'play' });
        } else {
          // Not asked for here: a restarted holder retaking, or a pass or take after the request ended. Only the app
          // starts playback. If the request ended by telling the app to play here (`playLocally`), or the state is this
          // device's own anchor (a restarted holder retaking with what it kept), publish this device's anchor as it is:
          // the previous holder then yields and is told to pause. Otherwise publish the cell's state paused at its
          // position.
          const mine = this.local;
          const wasPlayingLocally = this.playingLocally;
          this.playingLocally = false;
          if (mine && (wasPlayingLocally || (anchor && anchor.equals(mine)))) {
            this.publish(mine.restamped(this.clock.monoMs(), LOCAL_CLOCK, this.maximumProjectionMs));
          } else if (anchor) {
            const s = this.makeStart(anchor, publisher, { kind: 'local' });
            let paused: NowPlayingAnchor | undefined;
            try { paused = anchor.with({ positionMs: s.positionMs, playing: false, at: clampClock(this.clock.monoMs()) }); } catch { paused = undefined; }
            if (paused) { this.setLocal(paused); this.publish(paused); }
          } else if (mine) {
            const paused = mine.paused(this.clock.monoMs(), this.maximumProjectionMs);
            this.setLocal(paused); this.publish(paused);
          }
        }
        break;
      }
      case 'yielded': {
        const other = this.memberValue(event.to.holder);
        this.loseRole(event.to.rank === 1 && event.to.via === this.member ? { kind: 'passed', to: other } : { kind: 'displaced', by: other });
        this.clearPass();
        break;
      }
      case 'holderChanged':
        this.setState({ holderLapsed: false });
        if (event.claim && event.claim.holder !== this.member && this.followed !== event.claim.holder) { this.followed = event.claim.holder; this.ping(event.claim.holder); }
        break;
      case 'askReceived':
        if (!this.holdsRole || this.passingTo !== undefined || this.ignoresAsksForTests) return;
        // Every policy answers at once: nothing in 0.6 holds an ask open (§S12 "The role").
        if (this.handoffPolicy === 'never') { const cell = this.cell; this.send('decline', () => cell ? cell.decline(event.from) : Promise.resolve()); }
        else this.passTo(event.from);
        break;
      case 'declined':
        this.takeState = undefined;
        this.resolve({ kind: 'declined', by: this.memberValue(event.from) });
        break;
      case 'message': {
        this.setState({ holderLapsed: false });
        const anchor = NowPlayingAnchor.tryDecode(event.payload);
        if (anchor) this.setLast(anchor, event.claim.holder);
        if (event.claim.holder !== this.member && !this.offsets.has(event.claim.holder)) this.ping(event.claim.holder);
        break;
      }
      case 'snapshot': {
        this.setState({ holderLapsed: false });
        const anchor = NowPlayingAnchor.tryDecode(event.snapshot);
        // A passed claim's first state is the passer's stopped anchor, on the passer's clock.
        if (anchor) this.setLast(anchor, event.claim.rank === 1 && event.seq === 0 ? (event.claim.via ?? event.claim.holder) : event.claim.holder);
        break;
      }
      case 'presenceChanged': {
        const known = this.labels.get(event.member) !== undefined;
        const label = NowPlayingPresence.tryDecode(event.payload)?.label;
        this.labels.set(event.member, label);
        // A member heard for the first time may have joined after this device's last presence: answer it once.
        if (!known && label !== undefined) this.sendPresence();
        break;
      }
      case 'holderLapsed': this.setState({ holderLapsed: true }); break;
      case 'offsetChanged': {
        const o = this.offsets.get(event.peer);
        if (o && o.offset === event.offset && o.error === event.error) break;
        this.offsets.set(event.peer, { offset: event.offset, error: event.error, since: this.clock.monoMs() });
        break;
      }
      case 'latePass': case 'displaced':
        this.emit({ type: 'otherState', ...(optionalAnchor(event.snapshot)), from: this.memberValue(event.from) });
        break;
      case 'rejected':
        if (event.command === 'pass' && this.passingTo !== undefined) this.passRefused(this.passingTo, event.reason);
        // The core refuses an ask or take from a member that may not hold (`not-allowed`).
        if ((event.command === 'ask' || event.command === 'take') && this.waiting.size > 0) {
          this.resolve(this.playLocally(event.reason === 'not-allowed' ? { kind: 'readOnly' } : { kind: 'cellFailed', reason: event.reason }));
        }
        break;
      default: break;
    }
  }

  // The role

  /**
   * The pass of §S12: the role ends here and the app is told to pause (so the player stops advancing), then the player
   * is read (`positionProvider`, bounded), then the stopped anchor is published and passed as the snapshot. Commands
   * are admitted in this order.
   */
  private passTo(to: string): boolean {
    if (!this.holdsRole || this.passingTo !== undefined || !this.cell || this.failure) return false;
    const pausedAt = this.clock.monoMs();
    const lastUpdate = this.local ?? this.current.lastAnchor;
    this.passingTo = to;
    this.holdsRole = false;
    this.emit({ type: 'pause', reason: { kind: 'passed', to: this.memberValue(to) } });
    this.refresh();
    void this.finishPass(to, pausedAt, lastUpdate);
    return true;
  }
  private async finishPass(to: string, pausedAt: number, lastUpdate: NowPlayingAnchor | undefined): Promise<void> {
    const final = await this.stoppedAnchor(pausedAt, lastUpdate);
    // Meanwhile the asker may have taken, or the cell ended: then there is nothing to pass.
    const cell = this.cell;
    if (this.passingTo !== to || !cell || this.failure || this.closed) return;
    if (final) this.publish(final);
    const snapshot = final?.encode() ?? new Uint8Array();
    this.send('pass', () => cell.pass(to, snapshot));
    this.sendPresence();
    this.refresh();
  }
  /**
   * The anchor this device stopped at: the player's reading, taken now (after the pause), or else the last update
   * projected to the moment of the pause. Recorded in `state.lastStop`.
   */
  private async stoppedAnchor(pausedAt: number, lastUpdate: NowPlayingAnchor | undefined): Promise<NowPlayingAnchor | undefined> {
    const reading = await this.readPlayer();
    const now = clampClock(this.clock.monoMs());
    let final: NowPlayingAnchor | undefined;
    let source: NowPlayingPositionSource;
    if (reading.kind === 'player') {
      const p = reading.playback;
      try { final = new NowPlayingAnchor({ episode: p.episode, show: p.show, positionMs: p.positionMs, ratePermille: p.ratePermille ?? 1_000, playing: false, at: now }); } catch { final = undefined; }
      source = final ? { kind: 'player' } : { kind: 'lastUpdate', fallback: 'invalidReading' };
    } else {
      source = { kind: 'lastUpdate', fallback: reading.why };
    }
    if (!final && lastUpdate) {
      const p = lastUpdate.paused(pausedAt, this.maximumProjectionMs);
      try { final = p.with({ at: now }); } catch { final = p; }
    }
    this.setState({ lastStop: source });
    if (final) this.setLocal(final);
    return final;
  }
  /** One reading of `positionProvider`, or the reason there is none, within `positionTimeoutMs`. */
  private readPlayer(): Promise<Reading> {
    const provider = this.positionProvider;
    if (!provider) return Promise.resolve({ kind: 'fallback', why: 'noProvider' });
    return new Promise<Reading>(resolve => {
      let done = false;
      const settle = (r: Reading): void => { if (done) return; done = true; cancel(); resolve(r); };
      const cancel = this.clock.setTimer(() => settle({ kind: 'fallback', why: 'timedOut' }), this.positionTimeoutMs);
      Promise.resolve().then(provider).then(
        value => settle(value ? { kind: 'player', playback: value } : { kind: 'fallback', why: 'nothingLoaded' }),
        () => settle({ kind: 'fallback', why: 'invalidReading' }));
    });
  }
  /** How long the player is given: a quarter of `askTimeoutMs` at most, so a pass reaches the asker before it may take, and no more than 250 ms. */
  private get positionTimeoutMs(): number { return Math.max(1, this.options.positionTimeoutMs ?? Math.min(250, Math.floor(this.askTimeoutMs / 4))); }
  private passRefused(to: string, reason: string): void {
    this.clearPass();
    if (this.cell?.state.isHolder && !this.failure) {
      this.holdsRole = true;
      this.emit({ type: 'passFailed', to: this.memberValue(to), reason });
    }
  }
  /** Once per loss of the role: the app pauses. */
  private loseRole(reason: NowPlayingPauseReason): void {
    if (!this.holdsRole) return;
    this.holdsRole = false;
    const mine = this.local;
    if (mine?.playing) this.setLocal(mine.paused(this.clock.monoMs(), this.maximumProjectionMs));
    this.emit({ type: 'pause', reason });
    this.sendPresence();
  }
  /** This device starts playing as holder from `start`: its anchor is published as playing at that position. */
  private startPlaying(start: NowPlayingStart | undefined): void {
    if (!start) return;
    let anchor: NowPlayingAnchor;
    try { anchor = start.anchor.with({ positionMs: start.positionMs, playing: true, at: clampClock(this.clock.monoMs()) }); } catch { return; }
    this.setLocal(anchor);
    if (this.holdsRole) this.publish(anchor);
    this.sendPresence();
  }

  // Translation

  /**
   * The best start this device knows for `source`: its own anchor when it holds the role or knows no other, else the
   * cell's last anchor translated from its publisher's clock.
   */
  private best(source: NowPlayingStart['source']): NowPlayingStart | undefined {
    const last = this.current.lastAnchor;
    if ((this.holdsRole || !last) && this.local) return this.makeStart(this.local, this.member, source);
    if (last) return this.makeStart(last, this.lastAnchorClock, source);
    return this.local ? this.makeStart(this.local, this.member, source) : undefined;
  }
  private makeStart(anchor: NowPlayingAnchor, publisher: string | undefined, source: NowPlayingStart['source']): NowPlayingStart {
    const now = this.clock.monoMs();
    let clock: NowPlayingClockOffset | undefined;
    if (publisher === this.member) clock = LOCAL_CLOCK;
    else if (publisher !== undefined) {
      const o = this.offsets.get(publisher);
      if (o) clock = { offsetMs: o.offset, errorMs: o.error, sampleAgeMs: Math.max(0, now - o.since) };
    }
    const projection = clock ? anchor.projected(clampClock(now), clock, this.maximumProjectionMs) : undefined;
    return Object.freeze({
      source, anchor, positionMs: projection?.positionMs ?? anchor.positionMs,
      ...(publisher !== undefined ? { publisher } : {}), ...(projection ? { projection } : {}),
    });
  }
  private playLocally(reason: NowPlayingUnavailable): NowPlayingRequestOutcome {
    const start = this.best({ kind: 'local' });
    return start ? { kind: 'playLocally', reason, start } : { kind: 'playLocally', reason };
  }

  // Plumbing

  private unavailableReason(): NowPlayingUnavailable | undefined {
    if (this.closed || this.leaving) return { kind: 'closed' };
    if (this.failure) return this.failure;
    const cell = this.cell;
    if (!cell) return { kind: 'starting' };
    if (!this.streamLive) return { kind: 'streamDown' };
    const s = cell.state;
    if (!s.entitled) return { kind: 'notEntitled' };
    if (!s.canWrite) return { kind: 'readOnly' };
    return undefined;
  }
  private memberValue(id: string): NowPlayingMember {
    const label = id === this.member ? this.options.label : this.labels.get(id);
    return Object.freeze({ id, isThisDevice: id === this.member, ...(label !== undefined ? { label } : {}) });
  }
  private emit(event: NowPlayingEvent): void {
    if (this.eventListeners.size === 0) { if (this.undelivered.length < 64) this.undelivered.push(event); return; }
    for (const l of [...this.eventListeners]) { try { l(event); } catch { /* a listener's failure is its own */ } }
  }
  private resolve(outcome: NowPlayingRequestOutcome): void {
    // A request that ended by telling the app to play here: if this device later becomes holder anyway (its ask was
    // answered or the holder lapsed), what it publishes is its own playback, and the other device is told to pause.
    if (this.waiting.size > 0 && outcome.kind === 'playLocally') this.playingLocally = true;
    if (outcome.kind === 'cancelled') this.playingLocally = false;
    const all = [...this.waiting.values()];
    this.waiting.clear();
    this.requestDeadline?.(); this.requestDeadline = undefined;
    this.setState({ requesting: false });
    for (const r of all) r(outcome);
  }
  private setLocal(anchor: NowPlayingAnchor): void { this.local = anchor; this.setState({ localAnchor: anchor }); }
  private setLast(anchor: NowPlayingAnchor, publisher: string | undefined): void { this.lastAnchorClock = publisher; this.setState({ lastAnchor: anchor }); }
  private publish(anchor: NowPlayingAnchor): void {
    const cell = this.cell;
    if (!cell || this.failure) return;
    const payload = anchor.encode();
    this.send('publish', () => cell.publish(payload));
    this.lastPublished = this.clock.monoMs();
    this.setLast(anchor, this.member);
    this.arm();
  }
  private sendPresence(): void {
    const cell = this.cell;
    if (!cell || this.failure) return;
    let p: NowPlayingPresence;
    try { p = new NowPlayingPresence({ label: this.options.label, playing: this.holdsRole && this.local?.playing === true }); } catch { return; }
    const payload = p.encode();
    this.send('presence', () => cell.presence(payload));
    this.lastPresence = this.clock.monoMs();
    this.arm();
  }
  private ping(to: string): void {
    const cell = this.cell;
    if (!cell || this.failure) return;
    this.send('ping', () => cell.ping(to));
    this.lastPing.set(to, this.clock.monoMs());
    this.arm();
  }
  /** Admits one command to the cell host now, so commands keep the order of the calls that made them. */
  private send(name: string, command: () => Promise<unknown>): void {
    if (!this.cell || this.failure) return;
    let running: Promise<unknown>;
    try { running = command(); } catch (error) { running = Promise.reject(error); }
    running.then(() => {}, (error: unknown) => this.push({ kind: 'commandFailed', name, reason: codeOf(error) ?? describe(error) }));
  }

  /** The longest a playing holder goes between anchors: `republishMs`, kept within §S12's 60 s. */
  private get republishMs(): number { return Math.min(Math.max(this.options.republishMs ?? 30_000, 1_000), 59_000); }
  private get presenceMs(): number { return Math.max(1_000, Math.floor(this.presenceTimeoutMs / 3)); }
  private get pingMs(): number { return Math.max(1_000, this.options.pingMs ?? 30_000); }
  private clearTimer(): void { this.timer?.(); this.timer = undefined; this.due = Number.POSITIVE_INFINITY; }
  /**
   * Housekeeping, armed for the earliest of three deadlines: presence before it expires (every third of
   * `presenceTimeoutMs`, at least 1 s), the anchor while playing (`republishMs`), and the clock offset to a holder this
   * device follows (`pingMs`).
   */
  private arm(): void {
    this.clearTimer();
    const cell = this.cell;
    if (!cell || this.failure || this.closed) return;
    const now = this.clock.monoMs();
    let due = this.lastPresence + this.presenceMs;
    if (this.holdsRole && this.passingTo === undefined && this.local?.playing) due = Math.min(due, this.lastPublished + this.republishMs);
    const h = cell.state.holder;
    if (h !== undefined && h !== this.member) due = Math.min(due, (this.lastPing.get(h) ?? now) + this.pingMs);
    this.due = due;
    this.timer = this.clock.setTimer(() => { this.timer = undefined; this.push({ kind: 'tick' }); }, Math.max(0, due - now));
  }
  /** A deadline passed while its timer was held back (a hidden page): run it now. */
  private overdue(): void {
    if (this.clock.monoMs() >= this.due) { this.due = Number.POSITIVE_INFINITY; this.push({ kind: 'tick' }); }
  }
  private tick(): void {
    const cell = this.cell;
    if (!cell || this.failure) return;
    const now = this.clock.monoMs();
    if (now - this.lastPresence >= this.presenceMs) this.sendPresence();
    const mine = this.local;
    if (this.holdsRole && this.passingTo === undefined && mine?.playing && now - this.lastPublished >= this.republishMs) {
      this.publish(mine.restamped(now, LOCAL_CLOCK, this.maximumProjectionMs));
    }
    const h = cell.state.holder;
    if (h !== undefined && h !== this.member && now - (this.lastPing.get(h) ?? FAR_PAST) >= this.pingMs) this.ping(h);
    this.arm();
  }

  private setState(change: Partial<{ -readonly [K in keyof NowPlayingState]: NowPlayingState[K] }>): void {
    this.current = Object.freeze({ ...this.current, ...change });
  }
  private refresh(): void {
    const cs = this.cell?.state;
    const reason = this.unavailableReason();
    const availability = reason ? unavailable(reason) : AVAILABLE;
    const previous = this.current;
    const holder = cs?.holder !== undefined ? this.memberValue(cs.holder) : undefined;
    const next: NowPlayingState = Object.freeze({
      availability, isHolder: this.holdsRole, gated: this.holdsRole && (cs?.gated ?? false), holderLapsed: previous.holderLapsed,
      requesting: this.waiting.size > 0 || this.passWaiters.size > 0, writesPassiveProgress: this.holdsRole || availability.kind !== 'available',
      ...(holder ? { holder } : {}),
      ...(previous.lastAnchor ? { lastAnchor: previous.lastAnchor } : {}),
      ...(previous.localAnchor ? { localAnchor: previous.localAnchor } : {}),
      ...(previous.lastStop ? { lastStop: previous.lastStop } : {}),
    });
    const changedAvailability = JSON.stringify(availability) !== JSON.stringify(this.published?.availability ?? previous.availability);
    this.current = next;
    if (this.published && sameState(next, this.published)) return;
    this.published = next;
    for (const l of [...this.stateListeners]) { try { l(next); } catch { /* a listener's failure is its own */ } }
    if (changedAvailability) this.emit({ type: 'availabilityChanged', availability });
  }
  /** The state last given to listeners. */
  private published: NowPlayingState | undefined;
}

/** The holder of a stored claim (`{"claim":{…},"released":…}`) that was not released. */
function storedHolder(stored: StoredClaim | undefined): string | undefined {
  const text = stored?.claim;
  if (typeof text !== 'string') return undefined;
  try {
    const p = JSON.parse(text) as { released?: unknown; claim?: { holder?: unknown } };
    if (p.released === true) return undefined;
    return typeof p.claim?.holder === 'string' ? p.claim.holder : undefined;
  } catch { return undefined; }
}
function safeLive(stream: NowPlayingStream): boolean { try { return stream.live; } catch { return false; } }
function optionalAnchor(bytes: Uint8Array): { anchor?: NowPlayingAnchor } {
  const anchor = NowPlayingAnchor.tryDecode(bytes);
  return anchor ? { anchor } : {};
}
function sameBytes(a: Uint8Array, b: Uint8Array): boolean { return a.length === b.length && a.every((v, i) => v === b[i]); }
function sameState(a: NowPlayingState, b: NowPlayingState): boolean {
  const anchor = (x?: NowPlayingAnchor, y?: NowPlayingAnchor): boolean => x === y || (!!x && x.equals(y));
  return JSON.stringify(a.availability) === JSON.stringify(b.availability) && JSON.stringify(a.holder) === JSON.stringify(b.holder)
    && a.isHolder === b.isHolder && a.gated === b.gated && a.holderLapsed === b.holderLapsed && a.requesting === b.requesting
    && a.writesPassiveProgress === b.writesPassiveProgress && anchor(a.lastAnchor, b.lastAnchor) && anchor(a.localAnchor, b.localAnchor)
    && JSON.stringify(a.lastStop) === JSON.stringify(b.lastStop);
}
