/**
 * The page life cycle hooks a web player wires to its `NowPlayingSession` and `HomeStreamHost` (docs/now-playing.md
 * §10.5). The protocol needs nothing from them for correctness: the core repairs a link that went down, a holder that
 * was out of contact is gated and then retakes or yields, and the claim store's fence makes one tab supersede another.
 * They make the page react at once instead of waiting for a timer the browser may have throttled or frozen.
 */
import type { NowPlayingSession } from './session.js';

/** What the hooks call on the stream (`HomeStreamHost` provides it). */
export interface NowPlayingLifecycleStream { retryNow(): void }
/** Something that dispatches DOM events (`window`, `document`). */
export interface LifecycleTarget {
  addEventListener(type: string, listener: (event: Event) => void, options?: AddEventListenerOptions | boolean): void;
  removeEventListener(type: string, listener: (event: Event) => void, options?: EventListenerOptions | boolean): void;
}
export interface NowPlayingLifecycleOptions {
  /** Default `globalThis` (the window). */
  window?: LifecycleTarget;
  /** Default `globalThis.document`. */
  document?: LifecycleTarget & { visibilityState?: string };
  /**
   * What to do when the page is unloaded for good (`pagehide` not kept in the back/forward cache). Default `close`:
   * the stored claim stays, and the other devices take over after `holderTimeoutMs`. A release (`leave`) cannot be
   * relied on there: it waits for a durable write, and the page may be gone first.
   */
  onUnload?: 'close' | 'nothing';
}

/**
 * Wires the page life cycle to `session` and `stream`; returns the function that removes every listener.
 *
 * - `visibilitychange` to visible, `pageshow` from the back/forward cache, `resume` after a freeze, and `online`:
 *   `stream.retryNow()` (reconnect at once) and the session's housekeeping now. After `pageshow` (persisted) and
 *   `resume` the page may have been frozen, so the session also drops and re-measures its clock offsets
 *   (`session.resumed()`).
 * - `pagehide` that is not persisted: `session.close()` (the default `onUnload`): a holder is told to pause, every
 *   waiting request answers, and the stored claim is what the next start begins from.
 */
export function attachNowPlayingLifecycle(session: NowPlayingSession, stream: NowPlayingLifecycleStream, options: NowPlayingLifecycleOptions = {}): () => void {
  const win = options.window ?? (globalThis as unknown as LifecycleTarget);
  const doc = options.document ?? (globalThis as unknown as { document?: LifecycleTarget & { visibilityState?: string } }).document;
  const retry = (): void => { try { stream.retryNow(); } catch { /* the stream was stopped */ } };
  const awake = (): void => { retry(); session.checkNow(); };
  const resumed = (): void => { retry(); session.resumed(); };
  const visibility = (): void => { if (doc?.visibilityState === 'visible') awake(); };
  const pageshow = (event: Event): void => { if ((event as PageTransitionEvent).persisted) resumed(); };
  const pagehide = (event: Event): void => { if (!(event as PageTransitionEvent).persisted && (options.onUnload ?? 'close') === 'close') session.close(); };
  const added: [LifecycleTarget, string, (event: Event) => void][] = [];
  const add = (target: LifecycleTarget | undefined, type: string, listener: (event: Event) => void): void => {
    if (!target) return;
    target.addEventListener(type, listener);
    added.push([target, type, listener]);
  };
  add(doc, 'visibilitychange', visibility);
  // Page Lifecycle (Chromium): `resume` follows a freeze; `freeze` itself allows no asynchronous work, so nothing runs there.
  add(doc, 'resume', resumed);
  add(win, 'pageshow', pageshow);
  add(win, 'pagehide', pagehide);
  add(win, 'online', awake);
  return () => { for (const [target, type, listener] of added.splice(0)) target.removeEventListener(type, listener); };
}

/** The part of the Web Locks API the lease uses (`navigator.locks`). */
export interface TabLockManager {
  request(name: string, options: { mode?: 'exclusive'; steal?: boolean; ifAvailable?: boolean }, callback: (lock: unknown) => Promise<void> | void): Promise<unknown>;
  query?(): Promise<{ held?: { name?: string }[] }>;
}
/** The part of `BroadcastChannel` the lease uses. */
export interface TabChannel {
  postMessage(message: unknown): void;
  addEventListener(type: 'message', listener: (event: { data: unknown }) => void): void;
  close(): void;
}
export interface NowPlayingTabLeaseOptions {
  /** One lease per device identity: tabs of the same app and member share it (default `colophon-now-playing/<member>`). */
  name: string;
  /** Default `navigator.locks`; `null` for none (the channel alone). */
  locks?: TabLockManager | null;
  /** Default a `BroadcastChannel` of the lease's name; `null` for none. */
  channel?: TabChannel | null;
  /** How long a newcomer waits for the holding tab to say it paused before taking the lease anyway (default 500 ms). */
  ackMs?: number;
  /** Default `setTimeout`. */
  setTimer?: (run: () => void, ms: number) => () => void;
}
type LeaseMessage = { type: 'claim'; from: string } | { type: 'released'; from: string; to: string };

/**
 * An exclusive player lease among the tabs of one app on one device (one member, one claim store): a tab plays only
 * while it holds it. A newcomer asks; the holding tab pauses (its `onLost` listeners run, synchronously) and says so;
 * then the newcomer holds. Its job is to make the hand-over between tabs immediate; the claim store's fence stays what
 * decides which tab's cell acts (a superseded tab also gets `pause` from its session).
 *
 * With Web Locks, the lease is an exclusive lock: the holder keeps it until it releases or another tab steals it,
 * and a newcomer steals it only after the holder said it paused, or after `ackMs` without an answer (a frozen or
 * unresponsive tab). A tab whose lock was stolen learns it as soon as it runs again (its lock request fails) and
 * pauses then, before it does anything else. Without Web Locks, the same exchange runs over the channel alone, and a
 * tab that did not answer is taken over after `ackMs` without being able to know it until it reads the channel. With
 * neither, there is one tab as far as the lease can tell, and `acquire` resolves at once.
 */
export class NowPlayingTabLease {
  /** This tab's identity in the exchange. */
  readonly id: string;
  private readonly name: string;
  private readonly locks: TabLockManager | null;
  private readonly channel: TabChannel | null;
  private readonly ackMs: number;
  private readonly setTimer: (run: () => void, ms: number) => () => void;
  private readonly lost = new Set<() => void>();
  private holding = false;
  private releaseLock: (() => void) | undefined;
  private acks = new Map<string, () => void>();
  private closed = false;

  constructor(options: NowPlayingTabLeaseOptions) {
    this.name = options.name;
    this.id = Array.from(crypto.getRandomValues(new Uint8Array(8)), b => b.toString(16).padStart(2, '0')).join('');
    const nav = (globalThis as { navigator?: { locks?: TabLockManager } }).navigator;
    this.locks = options.locks === undefined ? (nav?.locks ?? null) : options.locks;
    const Channel = (globalThis as { BroadcastChannel?: new (name: string) => TabChannel }).BroadcastChannel;
    this.channel = options.channel === undefined ? (Channel ? new Channel(this.name) : null) : options.channel;
    this.ackMs = Math.max(0, options.ackMs ?? 500);
    this.setTimer = options.setTimer ?? ((run, ms) => { const t = setTimeout(run, ms); return () => clearTimeout(t); });
    this.channel?.addEventListener('message', event => this.message(event.data as LeaseMessage));
  }
  /** The lease for `member`'s player on this device. */
  static forMember(member: string, options: Omit<NowPlayingTabLeaseOptions, 'name'> = {}): NowPlayingTabLease {
    return new NowPlayingTabLease({ ...options, name: `colophon-now-playing/${member}` });
  }
  /** Whether this tab holds the lease (may play). */
  get held(): boolean { return this.holding; }
  /** Called, synchronously, when this tab loses the lease: pause the player there. Returns the function that stops it. */
  onLost(listener: () => void): () => void { this.lost.add(listener); return () => { this.lost.delete(listener); }; }

  /** Resolves once this tab holds the lease; the tab holding it is asked to pause first. */
  async acquire(): Promise<void> {
    if (this.closed) throw new Error('the lease is closed');
    if (this.holding) return;
    const busy = await this.someoneHolds();
    if (busy) await this.ask();
    if (!this.locks) { this.holding = true; return; }
    await new Promise<void>((resolve, reject) => {
      const granted = (): Promise<void> => new Promise<void>(release => {
        this.holding = true;
        this.releaseLock = release;
        resolve();
      });
      // A holder that answered has released already; one that did not (frozen, unresponsive) has its lock stolen.
      this.locks?.request(this.name, { mode: 'exclusive', steal: busy }, granted).then(
        () => { this.ended(); },
        (error: unknown) => { if (!this.holding) reject(error); else this.ended(); });
    });
  }
  /** Gives the lease up (after pausing): another tab may take it without waiting. */
  release(): void {
    if (!this.holding) return;
    this.holding = false;
    const release = this.releaseLock; this.releaseLock = undefined;
    release?.();
  }
  close(): void { this.release(); this.closed = true; try { this.channel?.close(); } catch { /* closed */ } }

  private async someoneHolds(): Promise<boolean> {
    if (this.locks?.query) {
      try { const q = await this.locks.query(); return (q.held ?? []).some(l => l.name === this.name); } catch { /* ask anyway */ }
    }
    return this.channel !== null;
  }
  /** Asks the holder to pause and waits for its answer, at most `ackMs`. */
  private ask(): Promise<void> {
    if (!this.channel) return Promise.resolve();
    return new Promise<void>(resolve => {
      const done = (): void => { stop(); this.acks.delete(this.id); resolve(); };
      const stop = this.setTimer(done, this.ackMs);
      this.acks.set(this.id, done);
      this.channel?.postMessage({ type: 'claim', from: this.id } satisfies LeaseMessage);
    });
  }
  private message(m: LeaseMessage): void {
    if (!m || typeof m !== 'object') return;
    if (m.type === 'claim' && m.from !== this.id && this.holding) {
      // Pause first, then let go, then say so: the newcomer plays only after this.
      this.holding = false;
      this.notifyLost();
      const release = this.releaseLock; this.releaseLock = undefined;
      release?.();
      this.channel?.postMessage({ type: 'released', from: this.id, to: m.from } satisfies LeaseMessage);
    }
    if (m.type === 'released' && m.to === this.id) this.acks.get(this.id)?.();
  }
  /** The lock ended (released, or stolen while this tab could not answer): a holder that did not let go pauses now. */
  private ended(): void {
    this.releaseLock = undefined;
    if (!this.holding) return;
    this.holding = false;
    this.notifyLost();
  }
  private notifyLost(): void { for (const l of [...this.lost]) { try { l(); } catch { /* the listener's own */ } } }
}
