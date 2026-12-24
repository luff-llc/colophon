/**
 * The wait of a browser that asked to join a library: is it let in, was it turned down, has its request ended. No
 * screens here (`web-library.ts` draws them) and no engine, so it runs the same in a test with a fake home.
 */
import { HomeTransportError } from './errors.js';
import { HomeInboxError, postRequest, requestEndsMs, requestStatus, type HomeInboxStatus } from './home-inbox.js';
import type { HomeTransport } from './transport.js';

export type JoinWaitState =
  /**
   * `kept`: the home holds the request, so a "Don't Allow" reaches this browser. `none`: the home answered that it can't
   * (it keeps no inbox, or takes no app's request), so nothing can. `unknown`: it hasn't said yet.
   */
  | { kind: 'waiting'; inbox: 'unknown' | 'kept' | 'none'; endsMs?: number }
  | { kind: 'declined'; atMs: number }
  | { kind: 'ended'; atMs: number }
  | { kind: 'admitted' };

/** The part of `document` the wait reads: nothing is asked while the page is hidden. */
export interface PageVisibility {
  readonly hidden: boolean;
  addEventListener(type: 'visibilitychange', listener: () => void): void;
  removeEventListener(type: 'visibilitychange', listener: () => void): void;
}

export interface JoinWaitOptions {
  /** The library's place at its home, and this browser's signed request (its envelope). */
  home: string;
  request: Uint8Array;
  transport: HomeTransport;
  /** Whether the library let this browser in (`ColophonSession.join`). */
  join(): Promise<boolean>;
  /** The state changed. */
  changed(state: JoinWaitState): void;
  /** A check finished: `error` when the library's home couldn't be asked. `asked` when the person asked for it. */
  checked(asked: boolean, error?: unknown): void;
  page?: PageVisibility;
  now?: () => number;
  /** Runs `run` after `ms`, and returns how to call it off. */
  later?: (run: () => void, ms: number) => () => void;
}

const SECOND = 1000;
const MINUTE = 60 * SECOND;
/** How long to the next check, by how long this browser has been looking: a person who is at both devices sees it at
 *  once, and a page left open for days asks its home once a minute. */
export function checkDelayMs(lookingForMs: number): number {
  if (lookingForMs < 3 * MINUTE) return 5 * SECOND;
  if (lookingForMs < 15 * MINUTE) return 15 * SECOND;
  return MINUTE;
}

/** Refusals that stay the same however often this request is sent: this home will never hold it. */
const NEVER_HELD = new Set(['notADevice', 'otherLibrary', 'notARequest', 'tooLarge']);

export class JoinWait {
  state: JoinWaitState;
  private readonly now: () => number;
  private readonly later: (run: () => void, ms: number) => () => void;
  private readonly abort = new AbortController();
  /** When the request ends, by its own date, or as its home says. */
  endsMs: number | undefined;
  private id: string | undefined;
  private inboxNotBefore = 0;
  private lookingSince: number;
  private checking = false;
  private callOff: (() => void) | undefined;

  constructor(private readonly options: JoinWaitOptions) {
    this.now = options.now ?? Date.now;
    this.later = options.later ?? ((run, ms) => { const timer = setTimeout(run, ms); return () => clearTimeout(timer); });
    this.endsMs = requestEndsMs(options.request);
    this.state = { kind: 'waiting', inbox: 'unknown', endsMs: this.endsMs };
    this.lookingSince = this.now();
  }

  /** Checks now, then again and again until the wait is over or `stop()`. */
  async start(): Promise<void> {
    this.options.page?.addEventListener('visibilitychange', this.visibility);
    await this.check(false);
  }

  stop(): void {
    this.abort.abort();
    this.pause();
    this.options.page?.removeEventListener('visibilitychange', this.visibility);
  }

  /** One check: whether the library let this browser in, then what its home says of the request. `asked` when the person
   *  asked for it, which also makes the next ones quick again. */
  async check(asked: boolean): Promise<void> {
    if (this.checking || this.stopped) return;
    this.checking = true;
    this.pause();
    if (asked) this.lookingSince = this.now();
    let error: unknown;
    let admitted = false;
    try {
      // Let in comes first: a request allowed late, or after a decline, is still an open library.
      admitted = await this.options.join();
      // Only a home that just answered for this library is asked about its inbox: its 404 then means "no inbox".
      if (!admitted && !this.stopped && this.state.kind === 'waiting') await this.askInbox();
    } catch (cause) {
      error = cause ?? new Error('unknown');
    } finally { this.checking = false; }
    if (this.stopped) return;
    if (admitted) return this.become({ kind: 'admitted' });
    if (this.state.kind === 'waiting' && this.endsMs !== undefined && this.now() >= this.endsMs) {
      this.become({ kind: 'ended', atMs: this.endsMs });
    }
    this.options.checked(asked, error);
    this.schedule();
  }

  private get stopped(): boolean { return this.abort.signal.aborted; }

  private become(state: JoinWaitState): void {
    const same = JSON.stringify(state) === JSON.stringify(this.state);
    this.state = state;
    if (!same) this.options.changed(state);
  }

  private async askInbox(): Promise<void> {
    if (this.state.kind !== 'waiting' || this.state.inbox === 'none' || this.now() < this.inboxNotBefore) return;
    const { home, request, transport } = this.options;
    try {
      let status: HomeInboxStatus;
      if (this.id === undefined) {
        const posted = await postRequest(home, request, transport, this.abort.signal);
        this.id = posted.id;
        status = posted;
      } else status = await requestStatus(home, this.id, transport, this.abort.signal);
      if (this.stopped) return;
      this.endsMs = status.endsMs;
      this.become(status.declinedMs === undefined
        ? { kind: 'waiting', inbox: 'kept', endsMs: status.endsMs } : { kind: 'declined', atMs: status.declinedMs });
    } catch (error) {
      if (this.stopped) return;
      // No answer is never "no inbox", and the home did just answer `join`: the next check asks again.
      if (error instanceof HomeTransportError) return;
      if (!(error instanceof HomeInboxError)) throw error;
      if (error.code === 'ended') {
        this.become({ kind: 'ended', atMs: this.endsMs ?? this.now() });
      } else if (error.reason === 'notFound' && this.id !== undefined) {
        // The home no longer holds a request it took: it is sent again at the next check.
        this.id = undefined;
      } else if (error.reason === 'notFound' || (error.code !== undefined && NEVER_HELD.has(error.code))) {
        this.become({ kind: 'waiting', inbox: 'none', endsMs: this.endsMs });
      } else {
        // Busy, full or unavailable for now.
        this.inboxNotBefore = this.now() + Math.max(error.retryAfterSeconds ?? 0, 30) * SECOND;
      }
    }
  }

  private readonly visibility = (): void => {
    if (this.options.page?.hidden) return this.pause();
    if (this.state.kind !== 'waiting') return;
    this.lookingSince = this.now();
    void this.check(false);
  };
  private pause(): void { this.callOff?.(); this.callOff = undefined; }
  private schedule(): void {
    this.pause();
    if (this.state.kind !== 'waiting' || this.options.page?.hidden) return;
    const now = this.now();
    const wait = checkDelayMs(now - this.lookingSince);
    // The end shows when it comes, not a check later.
    const untilEnd = this.endsMs === undefined ? wait : Math.max(0, this.endsMs - now);
    this.callOff = this.later(() => { void this.check(false); }, Math.min(wait, untilEnd));
  }
}
