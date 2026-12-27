/**
 * The wait of a browser that asked to join a library: is it let in, was it turned down, has its request ended. No
 * screens here (`web-library.ts` draws them), no timer (the page's `LibraryScheduler` runs `check` when it says) and no
 * engine, so it runs the same in a test with a fake home.
 */
import { HomeTransportError } from './errors.js';
import { HomeInboxError, postRequest, requestEndsMs, requestStatus, REQUEST_LIFETIME_MS, type HomeInboxStatus } from './home-inbox.js';
import type { HomeTransport } from './transport.js';

export type JoinWaitState =
  /**
   * `kept`: the home holds the request, so a "Don't Allow" reaches this browser. `none`: the home answered that it can't
   * (it keeps no inbox, or takes no app's request), so nothing can. `unknown`: it hasn't said yet. `letIn`: the library let
   * this browser in, and it opens once the person has compared the check (`join` answered `letIn`); it ends no more.
   */
  | { kind: 'waiting'; inbox: 'unknown' | 'kept' | 'none'; endsMs?: number; letIn?: true }
  | { kind: 'declined'; atMs: number }
  | { kind: 'ended'; atMs: number }
  | { kind: 'admitted' };

export interface JoinWaitOptions {
  /** The library's place at its home, and this browser's signed request (its envelope). */
  home: string;
  request: Uint8Array;
  transport: HomeTransport;
  /**
   * Whether the library let this browser in (`ColophonSession.join`). `letIn`: it did, and nothing of it was kept or opened,
   * as its check isn't compared yet (`ColophonSession.wasLetIn`).
   */
  join(): Promise<boolean | 'letIn'>;
  /** What this app says it reads, sent with its request; undefined where the home isn't known to take that (`postRequest`). Asked after `join`. */
  reads?(): string | undefined;
  /** The state changed. */
  changed(state: JoinWaitState): void;
  now?: () => number;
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
  /** When the request ends: by its own signed date, or earlier where its home says so. */
  endsMs: number | undefined;
  /** When the library's home last said whether this browser is let in. A check that got no answer doesn't move it. */
  checkedMs: number | undefined;
  private readonly signedEndsMs: number | undefined;
  private readonly now: () => number;
  private readonly abort = new AbortController();
  private id: string | undefined;
  private inboxNotBefore = 0;
  private lookingSince: number;
  private checking: Promise<void> | undefined;

  constructor(private readonly options: JoinWaitOptions) {
    this.now = options.now ?? Date.now;
    this.endsMs = this.signedEndsMs = requestEndsMs(options.request);
    this.state = { kind: 'waiting', inbox: 'unknown', endsMs: this.endsMs };
    this.lookingSince = this.now();
  }

  stop(): void { this.abort.abort(); }
  /** The person is here (the page was shown, or they asked): the next checks are quick again. */
  looking(): void { this.lookingSince = this.now(); }

  /** How long to the next check, or undefined when the wait is over. The end shows when it comes, not a check later. */
  get nextMs(): number | undefined {
    if (this.stopped || this.state.kind !== 'waiting') return undefined;
    const now = this.now();
    const wait = checkDelayMs(now - this.lookingSince);
    return this.endsMs === undefined || this.state.letIn ? wait : Math.min(wait, Math.max(0, this.endsMs - now));
  }

  /** One check: whether the library let this browser in, then what its home says of the request. Throws when the
   *  library's home couldn't be asked. A check during another is that one. After a decline or an end it still finds out
   *  whether the library let this browser in: those are only the home's word. */
  check(): Promise<void> {
    if (this.stopped) return Promise.resolve();
    return this.checking ??= this.look().finally(() => { this.checking = undefined; });
  }

  private async look(): Promise<void> {
    try {
      // Let in comes first: a request allowed late, or after a decline, is still an open library.
      const admitted = await this.options.join();
      if (this.stopped) return;
      this.checkedMs = this.now();
      if (admitted === true) return this.become({ kind: 'admitted' });
      // The home lists it no more: asking there again would only list it once more.
      if (admitted === 'letIn') return this.become({ kind: 'waiting', inbox: 'unknown', letIn: true });
      if (this.state.kind === 'waiting' && this.state.letIn) this.become({ kind: 'waiting', inbox: 'unknown', endsMs: this.endsMs });
      // Only a home that just answered for this library is asked about its inbox: its 404 then means "no inbox".
      await this.askInbox();
    } finally {
      if (!this.stopped && this.state.kind === 'waiting' && !this.state.letIn && this.endsMs !== undefined && this.now() >= this.endsMs) {
        this.become({ kind: 'ended', atMs: this.endsMs });
      }
    }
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
        const posted = await postRequest(home, request, transport, this.abort.signal, this.options.reads?.());
        this.id = posted.id;
        status = posted;
      } else status = await requestStatus(home, this.id, transport, this.abort.signal);
      if (this.stopped) return;
      // The home's dates count only within the request's own life, which this browser signed.
      const signed = this.signedEndsMs, madeMs = signed === undefined ? status.askedMs : signed - REQUEST_LIFETIME_MS;
      this.endsMs = signed === undefined ? status.endsMs : status.endsMs > madeMs ? Math.min(status.endsMs, signed) : signed;
      this.become(status.declinedMs === undefined
        ? { kind: 'waiting', inbox: 'kept', endsMs: this.endsMs } : { kind: 'declined', atMs: Math.max(madeMs, Math.min(status.declinedMs, this.now())) });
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
}
